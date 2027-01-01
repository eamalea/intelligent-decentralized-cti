"""Stable Python integration interface of P1.

    from cti_ai import analyze_report
    result = analyze_report(text, report_id="r-42")      # -> dict (JSON-serialisable)

or, to keep models in memory across calls (e.g. inside a P4 FastAPI app)::

    analyzer = CTIAnalyzer()            # loads models lazily, once
    result = analyzer.analyze(text, report_id="r-42")

The production classifier is described by ``models/selected_classifier.json``
(written by ``scripts/train_ensemble.py`` from validation results). If the
classifier artefacts are missing, ``ModelNotAvailableError`` is raised — P1
never returns a fabricated category.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime, timezone

import numpy as np

from . import __version__
from .config import Settings, get_settings
from .explain.explainers import explain_prediction
from .ioc.enrichment import enrich_iocs
from .ioc.extractor import EXTRACTOR_VERSION, IOCExtractor
from .labels import CATEGORIES, CATEGORY_DEFINITIONS
from .logging_utils import get_logger
from .schemas import SCHEMA_VERSION, AnalysisResult
from .security import InvalidInputError, sanitize_report_text, validate_report_id

log = get_logger("cti_ai.api")


class ModelNotAvailableError(RuntimeError):
    """Raised when the trained classifier cannot be loaded."""


class CTIAnalyzer:
    def __init__(self, settings: Settings | None = None, selection_path=None) -> None:
        self.settings = settings or get_settings()
        self.selection_path = selection_path or (self.settings.models_dir / "selected_classifier.json")
        self.ioc_extractor = IOCExtractor(min_confidence=self.settings.ioc_min_confidence)
        self._classifier = None
        self._selection: dict | None = None
        self._mapper = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------ lazy loading
    def _load_classifier(self):
        if self._classifier is not None:
            return self._classifier
        with self._lock:
            if self._classifier is not None:
                return self._classifier
            if not self.selection_path.exists():
                raise ModelNotAvailableError(
                    f"{self.selection_path} not found: train models (see p1_ai/README.md) or restore models/")
            sel = json.loads(self.selection_path.read_text("utf-8"))
            from .classification.ensemble import EnsembleClassifier
            from .classification.registry import load_classifier

            try:
                members = [load_classifier(m["family"], m["name"]) for m in sel["members"]]
            except FileNotFoundError as exc:
                raise ModelNotAvailableError(f"classifier artefact missing: {exc}") from exc
            meta_model = None
            if sel.get("method") == "stacking":
                import joblib

                from .security import verify_model_file

                path = self.settings.models_dir / sel["meta_model"]
                verify_model_file(path)
                meta_model = joblib.load(path)
            thr = sel.get("thresholds", {})
            self._classifier = EnsembleClassifier(
                members=members, method=sel.get("method", "soft_voting"), weights=sel.get("weights"),
                meta_model=meta_model,
                min_confidence=thr.get("min_confidence", self.settings.min_classification_confidence),
                min_margin=thr.get("min_margin", self.settings.min_classification_margin),
                long_min_confidence=thr.get("long_min_confidence"), long_min_margin=thr.get("long_min_margin"),
                long_doc_chars=thr.get("long_doc_chars", 2500),
                name=sel.get("name", "selected"), info=sel)
            self._selection = sel
            return self._classifier

    def _load_mapper(self):
        if self._mapper is not None:
            return self._mapper
        with self._lock:
            if self._mapper is None:
                from .mitre.knowledge_base import get_knowledge_base
                from .mitre.mapper import MitreMapper, TechniqueSentenceModel

                kb = get_knowledge_base()
                mdir = self.settings.models_dir / "mitre"
                model = None
                if (mdir / "technique_sentence_model.joblib").exists():
                    model = TechniqueSentenceModel.load(mdir)
                else:
                    log.warning("ATT&CK sentence model missing: MITRE mapping uses rules/names/similarity only")
                self._mapper = MitreMapper(kb, model)
        return self._mapper

    # ------------------------------------------------------------------- main
    def analyze(self, text: str, report_id: str | None = None, source: str | None = None,
                include_explanations: bool = True, include_suspected_false_positives: bool = True,
                mitre_top_k: int | None = None, validate_output: bool = True) -> dict:
        t0 = time.perf_counter()
        rid = validate_report_id(report_id)
        clean = sanitize_report_text(text, self.settings.max_report_chars)
        body = clean.text
        if not rid:
            rid = "sha256-" + hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
        warnings: list[str] = []

        # 1) IOC extraction (full text)
        ioc_res = self.ioc_extractor.extract(body, report_id=rid, source=source or "")
        iocs = [i.to_dict() for i in ioc_res.iocs]

        # 2) classification (text bounded for cost; long reports are chunked by the adapter)
        clf = self._load_classifier()
        cls_text = body[: self.settings.classifier_max_chars]
        if len(body) > len(cls_text):
            warnings.append(f"classification used the first {len(cls_text)} characters")
        det = clf.predict_details([cls_text])[0]

        # 3) MITRE ATT&CK suggestions
        mapper = self._load_mapper()
        suggestions = mapper.map(body, top_k=mitre_top_k or self.settings.mitre_top_k)
        from .mitre.mapper import suggestion_to_dict

        mitre = [suggestion_to_dict(s) for s in suggestions]

        # 4) contextual IOC enrichment (offline, report-internal only)
        enr = enrich_iocs(body, iocs, mitre)
        for ioc, e in zip(iocs, enr["iocs"]):
            ioc["enrichment"] = {k: e[k] for k in ("sentence", "sentence_index", "inferred_roles",
                                                   "related_techniques", "relation_basis")}
        if not include_suspected_false_positives:
            iocs = [i for i in iocs if not i["suspected_false_positive"]]

        # 5) explanations
        explanations: dict = {"mitre": "each suggestion carries its evidence sentences, sources and justification"}
        if include_explanations:
            k = CATEGORIES.index(det["top_category"])
            # the explanation is computed on the member with the largest fusion weight / first member
            members = clf.members
            idx = int(np.argmax(clf.weights)) if clf.weights else 0
            try:
                explanations["classification"] = explain_prediction(members[idx], cls_text, k)
                explanations["classification"]["explained_model"] = members[idx].name
                if len(members) > 1:
                    explanations["classification"]["note"] = (
                        "explanation of the dominant ensemble member; fused probabilities are in 'classification'")
            except Exception as exc:  # explanation must never break the analysis
                log.exception("explanation failed")
                warnings.append(f"explanation unavailable: {type(exc).__name__}")
        explanations["category_definition"] = CATEGORY_DEFINITIONS.get(det["top_category"])

        result = {
            "schema_version": SCHEMA_VERSION,
            "report_id": rid,
            "predicted_category": det["predicted_category"],
            "category_probabilities": det["category_probabilities"],
            "classification_confidence": det["classification_confidence"],
            "classification": {k: det[k] for k in ("top_category", "margin", "normalized_entropy", "uncertain",
                                                   "uncertainty_reasons", "members_disagree", "member_predictions",
                                                   "member_std_of_top_class", "fusion_method")},
            "extracted_iocs": iocs,
            "ioc_inconsistencies": ioc_res.inconsistencies,
            "ioc_clusters": enr["clusters"],
            "mitre_suggestions": mitre,
            "explanations": explanations,
            "model_metadata": {
                "p1_version": __version__,
                "classifier": {"name": clf.name, "fusion_method": clf.method,
                               "members": [m.name for m in clf.members], "weights": clf.weights,
                               "selection": (self._selection or {}).get("selection_rationale"),
                               "thresholds": {"min_confidence": clf.min_confidence, "min_margin": clf.min_margin,
                                              "long_min_confidence": clf.long_min_confidence,
                                              "long_min_margin": clf.long_min_margin,
                                              "long_doc_chars": clf.long_doc_chars}},
                "ioc_extractor": EXTRACTOR_VERSION,
                "mitre": {"attack_version": mapper.kb.version, "sentence_model": getattr(mapper.model, "meta", None)},
            },
            "analysis_metadata": {
                "analyzed_at": datetime.now(timezone.utc).isoformat(),
                "processing_time_ms": round(1000 * (time.perf_counter() - t0), 1),
                "input_chars": clean.original_length,
                "truncated": clean.truncated,
                "security_flags": clean.security_flags,
                "input_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
                "source": source,
                "ioc_stats": ioc_res.stats,
                "warnings": warnings,
                "content_policy": "report content is treated as data only; nothing in it is executed or followed",
            },
        }
        if validate_output:
            AnalysisResult.model_validate(result)
        return json.loads(json.dumps(result, default=_json_default))


def _json_default(o):
    if isinstance(o, (np.floating,)):
        return float(o)
    if isinstance(o, (np.integer,)):
        return int(o)
    raise TypeError(type(o).__name__)


_default_analyzer: CTIAnalyzer | None = None
_default_lock = threading.Lock()


def analyze_report(text: str, report_id: str | None = None, **kwargs) -> dict:
    """Analyse one CTI report and return the P1 JSON result (see schemas.AnalysisResult)."""
    global _default_analyzer
    with _default_lock:
        if _default_analyzer is None:
            _default_analyzer = CTIAnalyzer()
    return _default_analyzer.analyze(text, report_id=report_id, **kwargs)


__all__ = ["CTIAnalyzer", "analyze_report", "ModelNotAvailableError", "InvalidInputError"]
