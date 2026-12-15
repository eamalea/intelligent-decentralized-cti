"""Threat-category taxonomy used by every P1 component.

These are the four categories fixed by the project README (shared with P2/P4).
A report receives the category of its *main subject*; see
``docs/ANNOTATION_GUIDE.md`` for the tie-breaking rules.
"""
from __future__ import annotations

CATEGORIES: tuple[str, ...] = ("phishing", "ransomware", "malware", "vulnerability_exploitation")
UNCERTAIN = "uncertain"  # returned when no category is supported with enough confidence

CATEGORY_DEFINITIONS: dict[str, str] = {
    "phishing": (
        "Phishing and spearphishing: deceptive messages, malicious attachments or links, credential-harvesting "
        "pages, and phishing for information."
    ),
    "ransomware": (
        "Ransomware and data-extortion operations: encryption of victim data for ransom, inhibition of recovery, "
        "double extortion, ransomware-as-a-service."
    ),
    "malware": (
        "Malicious software other than ransomware: backdoors, trojans, information stealers, loaders, botnets, "
        "wipers, spyware."
    ),
    "vulnerability_exploitation": (
        "Exploitation of software vulnerabilities (often identified by a CVE): public-facing applications, client "
        "applications, remote services, privilege escalation."
    ),
}

LABEL2ID = {c: i for i, c in enumerate(CATEGORIES)}
ID2LABEL = {i: c for c, i in LABEL2ID.items()}
