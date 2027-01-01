"""Représentation canonique d'un rapport : la seule entrée du calcul d'empreinte.

Règles (identiques à la soumission et à la vérification) :
* uniquement les champs ci-dessous ; votes, statut, score et identifiant MISP en sont exclus ;
* IOC dédupliqués et triés par (type, valeur), techniques triées ;
* sérialisation JSON RFC 8785 en UTF-8, puis SHA-256.
"""
from __future__ import annotations

from .cti_hash import canonicalize_report, compute_report_hash

CANONICAL_VERSION = "cti-report/1"


def canonical_payload(report: dict, text: str | None = None) -> dict:
    analysis = report["analysis"]
    return {
        "schema": CANONICAL_VERSION,
        "report_id": report["report_id"],
        "submitter": report["owner"],
        "title": report["title"],
        "text": report["text"] if text is None else text,
        "source": report["source"],
        "source_url": report["source_url"],
        "published_at": report["published_at"],
        "category": analysis["category"],
        "iocs": [{"type": t, "value": v} for t, v in sorted({(i["type"], i["value"]) for i in analysis["iocs"]})],
        "mitre_techniques": sorted({m["technique_id"] for m in analysis["mitre"]}),
    }


def canonical_bytes(report: dict) -> bytes:
    return canonicalize_report(canonical_payload(report))


def report_hash(report: dict, text: str | None = None) -> str:
    return "0x" + compute_report_hash(canonical_payload(report, text))
