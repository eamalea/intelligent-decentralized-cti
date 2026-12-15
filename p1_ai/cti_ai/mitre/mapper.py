"""Hybrid MITRE ATT&CK technique mapper.

Evidence sources (all computed per sentence, offsets kept):

=======================  ===========================================================
``explicit_id``          the report cites the technique ID (e.g. "T1059.001")
``expert_rule``          curated contextual expression (rules.py)
``technique_name``       the official ATT&CK technique name appears verbatim
``ml_model``             sentence classifier trained on ATT&CK procedure examples
``description_similarity`` TF-IDF cosine with the official technique description
=======================  ===========================================================

Fusion: noisy-OR of the best score of each source (weights in ``SOURCE_WEIGHTS``).

Status (never "certain"):
* ``confirmed`` — explicit ID in the report, **or** an expert rule corroborated by
  an independent source (another rule hit in a different sentence, the
  technique name, or the ML model with p >= 0.5). Similarity alone never confirms.
* ``suggested`` — anything else; requires analyst validation.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

import joblib
import numpy as np

from ..config import get_settings
from ..preprocessing.text_cleaning import split_sentences, strip_citations
from ..security import record_model_hash, verify_model_file
from .knowledge_base import AttackKnowledgeBase
from .rules import COMPILED, TIER_SCORE

TECH_ID_RX = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b")
SOURCE_WEIGHTS = {"explicit_id": 1.0, "expert_rule": 1.0, "technique_name": 1.0, "ml_model": 1.0,
                  "description_similarity": 0.6}
NAME_SCORE = 0.55
# single-word names are only used when distinctive
DISTINCTIVE_SINGLE_WORD_NAMES = {
    "powershell", "phishing", "masquerading", "rootkit", "keylogging", "timestomp", "bootkit", "rundll32",
    "regsvr32", "mshta", "msiexec", "kerberoasting", "steganography", "cron", "defacement", "regsvcs/regasm",
    "odbcconf", "installutil", "cmstp", "bitsadmin", "netsh", "wmi",
}


@dataclass
class Evidence:
    source: str
    score: float
    sentence: str
    start: int
    end: int
    detail: str = ""


@dataclass
class TechniqueSuggestion:
    technique_id: str
    technique_name: str
    tactics: list[str]
    description: str
    url: str
    confidence: float
    status: str
    match_types: list[str]
    evidence: list[dict] = field(default_factory=list)
    justification: str = ""
    parent_technique_id: str | None = None
    mitre_source: dict = field(default_factory=dict)


# --------------------------------------------------------------------- ML model
class TechniqueSentenceModel:
    """TF-IDF + linear (log-loss SGD, one-vs-rest) sentence -> technique model."""

    def __init__(self, pipeline=None, classes: list[str] | None = None, meta: dict | None = None) -> None:
        self.pipeline = pipeline
        self.classes = classes or []
        self.meta = meta or {}

    @classmethod
    def train(cls, sentences: list[str], labels: list[str], min_examples: int = 3, seed: int = 13
              ) -> "TechniqueSentenceModel":
        from collections import Counter

        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import SGDClassifier
        from sklearn.pipeline import FeatureUnion, Pipeline

        cnt = Counter(labels)
        keep = [i for i, lab in enumerate(labels) if cnt[lab] >= min_examples]
        X = [sentences[i] for i in keep]
        y = [labels[i] for i in keep]
        feats = FeatureUnion([
            ("w", TfidfVectorizer(preprocessor=_prep, ngram_range=(1, 2), min_df=2, sublinear_tf=True, max_features=150000)),
            ("c", TfidfVectorizer(preprocessor=_prep, analyzer="char_wb", ngram_range=(3, 5), min_df=3, sublinear_tf=True,
                                  max_features=150000)),
        ])
        clf = SGDClassifier(loss="log_loss", alpha=2e-6, max_iter=40, tol=1e-4, class_weight=None,
                            random_state=seed, n_jobs=-1)
        t0 = time.perf_counter()
        pipe = Pipeline([("f", feats), ("clf", clf)]).fit(X, y)
        meta = {"n_sentences": len(X), "n_classes": len(set(y)), "min_examples": min_examples,
                "train_time_s": time.perf_counter() - t0, "model": "TF-IDF word(1-2)+char(3-5) + SGD log-loss OvR"}
        return cls(pipe, list(pipe.classes_), meta)

    def predict_proba(self, sentences: list[str]) -> np.ndarray:
        p = self.pipeline.predict_proba(sentences)
        return p / np.clip(p.sum(axis=1, keepdims=True), 1e-12, None)  # OvR -> normalised

    def save(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / "technique_sentence_model.joblib"
        joblib.dump({"pipeline": self.pipeline, "classes": self.classes}, path, compress=3)
        digest = record_model_hash(path)
        (directory / "technique_sentence_model.meta.json").write_text(
            json.dumps(dict(self.meta, sha256=digest), indent=2), "utf-8")
        return path

    @classmethod
    def load(cls, directory: Path) -> "TechniqueSentenceModel":
        path = directory / "technique_sentence_model.joblib"
        verify_model_file(path)
        obj = joblib.load(path)
        mp = directory / "technique_sentence_model.meta.json"
        meta = json.loads(mp.read_text("utf-8")) if mp.exists() else {}
        return cls(obj["pipeline"], obj["classes"], meta)


def _prep(text: str) -> str:
    from ..preprocessing.text_cleaning import clean_for_classification

    return clean_for_classification(text)


# --------------------------------------------------------------------- mapper
class MitreMapper:
    def __init__(self, kb: AttackKnowledgeBase, sentence_model: TechniqueSentenceModel | None = None,
                 use_sources: tuple[str, ...] = tuple(SOURCE_WEIGHTS), ml_min_prob: float = 0.15,
                 sim_min: float = 0.25) -> None:
        self.kb = kb
        self.model = sentence_model
        self.use = set(use_sources)
        self.ml_min_prob = ml_min_prob
        self.sim_min = sim_min
        self._names = self._build_name_patterns()
        self._desc_vec = None
        self._desc_ids: list[str] = []
        self._desc_X = None

    # ---------------------------------------------------------------- builders
    def _build_name_patterns(self) -> list[tuple[str, re.Pattern]]:
        out = []
        for tid, t in self.kb.techniques.items():
            if t["domain"] != "enterprise":
                continue
            nm = t["name"].strip()
            if " " not in nm and nm.lower() not in DISTINCTIVE_SINGLE_WORD_NAMES:
                continue
            if len(nm) < 5:
                continue
            out.append((tid, re.compile(rf"(?<![\w-]){re.escape(nm)}(?![\w-])", re.I)))
        return out

    def _ensure_desc_index(self) -> None:
        if self._desc_vec is not None:
            return
        from sklearn.feature_extraction.text import TfidfVectorizer

        ids, docs = [], []
        for tid, t in self.kb.techniques.items():
            if t["domain"] != "enterprise":
                continue
            ids.append(tid)
            docs.append(t["name"] + ". " + t["description"][:1500])
        self._desc_vec = TfidfVectorizer(preprocessor=_prep, ngram_range=(1, 2), min_df=1, sublinear_tf=True,
                                         stop_words="english")
        self._desc_X = self._desc_vec.fit_transform(docs)
        self._desc_ids = ids

    # ---------------------------------------------------------------- mapping
    def collect_evidence(self, text: str) -> dict[str, list[Evidence]]:
        text = strip_citations(text)
        sents = [s for s in split_sentences(text) if len(s[2]) >= 8]
        ev: dict[str, list[Evidence]] = {}

        def add(tid: str, e: Evidence) -> None:
            if self.kb.technique(tid) is None:
                return
            ev.setdefault(tid, []).append(e)

        for s, e, sent in sents:
            if "explicit_id" in self.use:
                for m in TECH_ID_RX.finditer(sent):
                    cited = m.group(1).upper()
                    cur = self.kb.resolve(cited)
                    if cur:
                        note = f"cites {cited}" + (f" (revoked in ATT&CK v{self.kb.version}, now {cur})"
                                                   if cur != cited else "")
                        add(cur, Evidence("explicit_id", 0.99, sent, s, e, note))
            if "expert_rule" in self.use:
                for tid, tier, rxs, why in COMPILED:
                    for rx in rxs:
                        m = rx.search(sent)
                        if m:
                            add(tid, Evidence("expert_rule", TIER_SCORE[tier], sent, s, e,
                                              f"{why} (matched '{m.group(0)[:60]}', {tier} precision rule)"))
                            break
            if "technique_name" in self.use:
                for tid, rx in self._names:
                    m = rx.search(sent)
                    if m:
                        add(tid, Evidence("technique_name", NAME_SCORE, sent, s, e,
                                          f"official technique name '{m.group(0)}' mentioned"))
        if "ml_model" in self.use and self.model is not None and sents:
            P = self.model.predict_proba([x[2] for x in sents])
            for i, (s, e, sent) in enumerate(sents):
                for j in np.where(P[i] >= self.ml_min_prob)[0]:
                    add(self.model.classes[j], Evidence("ml_model", float(P[i, j]), sent, s, e,
                                                        f"sentence classifier p={P[i, j]:.2f}"))
        if "description_similarity" in self.use and sents:
            self._ensure_desc_index()
            S = (self._desc_vec.transform([x[2] for x in sents]) @ self._desc_X.T).toarray()
            for i, (s, e, sent) in enumerate(sents):
                for j in np.where(S[i] >= self.sim_min)[0]:
                    add(self._desc_ids[j], Evidence("description_similarity", float(min(1.0, S[i, j] * 1.5)), sent, s, e,
                                                    f"cosine={S[i, j]:.2f} with the official ATT&CK description"))
        return ev

    @staticmethod
    def fuse(evs: list[Evidence]) -> tuple[float, str, list[str]]:
        best: dict[str, float] = {}
        for e in evs:
            best[e.source] = max(best.get(e.source, 0.0), e.score)
        miss = 1.0
        for src, sc in best.items():
            miss *= 1.0 - SOURCE_WEIGHTS.get(src, 0.5) * sc
        conf = 1.0 - miss
        srcs = set(best)
        rule_sents = {e.start for e in evs if e.source == "expert_rule"}
        corroborated = "expert_rule" in srcs and (
            len(rule_sents) >= 2 or "technique_name" in srcs or best.get("ml_model", 0) >= 0.5)
        status = "confirmed" if ("explicit_id" in srcs or corroborated) else "suggested"
        return round(conf, 4), status, sorted(srcs)

    def map(self, text: str, top_k: int | None = None, min_confidence: float = 0.30) -> list[TechniqueSuggestion]:
        top_k = top_k or get_settings().mitre_top_k
        ev = self.collect_evidence(text)
        out: list[TechniqueSuggestion] = []
        for tid, evs in ev.items():
            conf, status, srcs = self.fuse(evs)
            if conf < min_confidence:
                continue
            t = self.kb.technique(tid)
            evs_sorted = sorted(evs, key=lambda x: -x.score)
            seen, top_ev = set(), []
            for e in evs_sorted:
                key = (e.source, e.start)
                if key in seen:
                    continue
                seen.add(key)
                top_ev.append({"source": e.source, "score": round(e.score, 3), "text": e.sentence[:300],
                               "char_start": e.start, "char_end": e.end, "detail": e.detail})
                if len(top_ev) >= 3:
                    break
            best_per_source: dict[str, Evidence] = {}
            for e in evs_sorted:
                best_per_source.setdefault(e.source, e)
            just = "; ".join(f"{src}: {e.detail}" for src, e in best_per_source.items())
            out.append(TechniqueSuggestion(
                technique_id=tid, technique_name=self.kb.full_name(tid), tactics=t["tactics"],
                description=t["description"][:400], url=t["url"], confidence=conf, status=status, match_types=srcs,
                evidence=top_ev,
                justification=(("Confirmed by " if status == "confirmed" else "Suggested by ") + just +
                               (". Candidate to be validated by an analyst." if status == "suggested" else ".")),
                parent_technique_id=t["parent_id"], mitre_source={
                    "name": "MITRE ATT&CK", "version": self.kb.version, "url": t["url"]},
            ))
        out.sort(key=lambda x: -x.confidence)
        return out[:top_k]

    def rank(self, text: str, k: int = 50) -> list[tuple[str, float]]:
        """Ranked (technique, score) list for evaluation."""
        return [(s.technique_id, s.confidence) for s in self.map(text, top_k=k, min_confidence=0.0)]


def suggestion_to_dict(s: TechniqueSuggestion) -> dict:
    return asdict(s)
