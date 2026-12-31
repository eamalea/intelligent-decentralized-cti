"""Rapport analysé minimal, pour tester une règle sans lancer le pipeline IA."""
from __future__ import annotations


def ioc(type_: str, value: str, confidence: float = 0.9, suspect: bool = False, **attributes) -> dict:
    return {"type": type_, "value": value, "raw": value, "confidence": confidence, "count": 1,
            "suspected_false_positive": suspect, "reasons": ["private_range"] if suspect else [], "flags": [],
            "context": "", "attributes": attributes, "known_in": []}


def technique(technique_id: str = "T1566.001", name: str = "Phishing: Spearphishing Attachment", confidence=0.8) -> dict:
    return {"technique_id": technique_id, "technique_name": name, "tactics": ["Initial Access"],
            "confidence": confidence, "status": "suggested", "justification": "mot-clé", "evidence": [], "url": ""}


def report(report_id: str = "CTI-001", iocs: list | None = None, mitre: list | None = None, **fields) -> dict:
    analysis = {"category": "phishing", "predicted_label": "phishing", "confidence": 1.0, "uncertain": False,
                "iocs": iocs if iocs is not None else [ioc("domain", "evil.example")],
                "mitre": mitre if mitre is not None else [technique()], "inconsistencies": []}
    analysis.update(fields.pop("analysis", {}))
    return {"report_id": report_id, "title": "Titre", "text": "x" * 200, "owner": "A", "source": "CERT",
            "source_url": "https://cert.example/1", "published_at": "2026-12-01", "is_synthetic": True,
            "analysis": analysis, **fields}


def chain(b: bool | None, c: bool | None, reputation: int = 50, status: str = "PENDING") -> dict:
    votes = [{"organization": o, "voted": v is not None, "approve": v} for o, v in (("B", b), ("C", c))]
    return {"submitter_reputation": reputation, "eligible_votes": 2, "votes": votes, "status": status}
