"""Category labels for the team taxonomy (phishing, ransomware, malware,
vulnerability_exploitation), derived from the structure of ATT&CK.

* ``phishing`` / ``vulnerability_exploitation`` — label of a *sentence*: the
  technique MITRE mapped it to belongs to the corresponding technique family.
  This is MITRE's own annotation, not a keyword rule.
* ``ransomware`` / ``malware`` — label of a *software entity*: ransomware when
  the defining first sentence of its ATT&CK description says so; malware for any
  other ATT&CK object of type ``malware``. Software whose description mentions
  ransomware elsewhere is ambiguous and excluded, unless reviewed in
  ``data/annotations/entity_label_overrides.csv``.

Every decision is written to ``data/processed/entity_labels_audit.csv``.
"""
from __future__ import annotations

import re

PHISHING_TECHNIQUES = {"T1566", "T1598", "T1534", "T1660"}
EXPLOITATION_TECHNIQUES = {
    "T1190", "T1203", "T1068", "T1210", "T1211", "T1212",  # enterprise
    "T1404", "T1428", "T1658", "T1664",  # mobile
    "T0819", "T0820", "T0866", "T0890",  # ics
}
# behaviours that make an excerpt recognisable as ransomware activity
RANSOM_IMPACT_TECHNIQUES = {"T1486", "T1490", "T1489", "T1657", "T1471"}

_SENT = re.compile(r"(?<=[.!?])\s+")
_RANSOM = re.compile(r"\bransomware\b", re.I)
DUAL_USE = re.compile(r"\b(?:open[- ]source|publicly available|penetration[- ]test\w*|red[- ]team\w*|"
                      r"legitimate (?:tool|software|utility)|commercial(?:ly available)? (?:tool|software)|"
                      r"post-exploitation (?:framework|tool))\b", re.I)


def base_technique(technique_id: str) -> str:
    return technique_id.split(".")[0]


def sentence_category(technique_id: str) -> str | None:
    b = base_technique(technique_id)
    if b in PHISHING_TECHNIQUES:
        return "phishing"
    if b in EXPLOITATION_TECHNIQUES:
        return "vulnerability_exploitation"
    return None


def label_entity(entity: dict) -> dict:
    """Software-level label (ransomware / malware / None)."""
    desc = entity.get("description", "")
    first = _SENT.split(desc.strip())[0] if desc else ""
    out = {"attack_id": entity["attack_id"], "name": entity["name"], "type": entity["type"], "category": None,
           "annotation_status": "not_software", "rule": "only malware objects carry a software label", "evidence": {}}
    if entity["type"] != "malware":
        return out
    if DUAL_USE.search(first):
        out.update(annotation_status="excluded", rule="dual_use_excluded",
                   evidence={"first_sentence": [DUAL_USE.search(first).group(0)]})
    elif _RANSOM.search(first):
        out.update(category="ransomware", annotation_status="silver_rule_description",
                   rule="first_sentence_says_ransomware", evidence={"first_sentence": [first[:200]]})
    elif _RANSOM.search(desc):
        out.update(annotation_status="ambiguous", rule="ransomware_mentioned_outside_first_sentence")
    else:
        out.update(category="malware", annotation_status="silver_attack_type", rule="attack_object_type_malware")
    return out
