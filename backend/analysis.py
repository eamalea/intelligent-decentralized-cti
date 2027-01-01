"""Pont entre le module IA (``p1_ai/cti_ai``) et le contrat JSON de la plateforme."""
from __future__ import annotations

import sys

from .config import ROOT
from .errors import AnalysisUnavailable, InvalidRequest

if str(ROOT / "p1_ai") not in sys.path:
    sys.path.insert(0, str(ROOT / "p1_ai"))

from cti_ai.api import CTIAnalyzer, ModelNotAvailableError  # noqa: E402
from cti_ai.security import InvalidInputError  # noqa: E402

# Libellés français des incohérences détectées par p1_ai (le code reste la référence stable).
INCONSISTENCIES = {
    "hash_label_mismatch": "l'algorithme annoncé dans le texte ne correspond pas à la longueur de l'empreinte",
    "non_routable_ip": "adresse non routable sur Internet (plage privée, réservée ou de documentation)",
    "non_routable_url_host": "l'hôte de l'URL n'est pas accessible depuis Internet",
    "ambiguous_ip_notation": "octet avec des zéros en tête : notation ambiguë",
    "mixed_defanging": "indicateur écrit à la fois sous forme neutralisée et sous forme active",
    "benign_domain_in_ioc_url": "domaine légitime courant, utilisé comme hôte d'une URL relevée",
}

__all__ = ["CTIAnalyzer", "run_analysis"]


def run_analysis(analyzer, title: str, text: str, report_id: str, source: str | None) -> dict:
    """NLP -> ML -> MITRE. Le titre est analysé avec le texte : il énonce le sujet principal."""
    try:
        raw = analyzer.analyze(f"{title.rstrip('.')}.\n{text}", report_id=report_id, source=source)
    except InvalidInputError as exc:
        raise InvalidRequest(f"Rapport refusé par l'analyse : {exc}") from exc
    except ModelNotAvailableError as exc:
        raise AnalysisUnavailable(f"Modèle de classification indisponible : {exc}") from exc

    explanation = raw["explanations"].get("classification", {})
    return {
        "category": raw["predicted_category"],
        "predicted_label": raw["classification"]["top_category"],
        "probabilities": raw["category_probabilities"],
        "confidence": raw["classification_confidence"],
        "uncertain": raw["classification"]["uncertain"],
        "explanation": {
            "definition": raw["explanations"].get("category_definition"),
            "reasons": raw["classification"]["uncertainty_reasons"],
            "details": explanation,
        },
        "iocs": [{
            "type": i["type"], "value": i["value"], "raw": i["raw"], "confidence": i["confidence"],
            "count": i["count"], "suspected_false_positive": i["suspected_false_positive"],
            "reasons": i["false_positive_reasons"], "flags": i["flags"], "context": i["context"],
            "attributes": i["attributes"], "known_in": [],
        } for i in raw["extracted_iocs"]],
        "mitre": [{k: m[k] for k in ("technique_id", "technique_name", "tactics", "confidence", "status",
                                     "justification", "evidence", "url")} for m in raw["mitre_suggestions"]],
        "inconsistencies": [{**i, "message": INCONSISTENCIES.get(i["code"], i["message"])}
                            for i in raw["ioc_inconsistencies"]],
        "alerts": [],
        "analyzed_at": raw["analysis_metadata"]["analyzed_at"],
        "processing_time_ms": raw["analysis_metadata"]["processing_time_ms"],
        "versions": {
            "classifier": raw["model_metadata"]["classifier"]["name"],
            "ioc_extractor": raw["model_metadata"]["ioc_extractor"],
            "attack": raw["model_metadata"]["mitre"]["attack_version"],
        },
    }
