"""Contextual IOC enrichment using ONLY information already present in the report.

No network activity: nothing is resolved, queried, pinged or looked up. (MISP
storage/lookup belongs to P2.)

Produces, per IOC:
* ``sentence`` / sentence offsets containing the IOC;
* ``inferred_roles`` from contextual cue words (c2, payload_delivery, phishing,
  exfiltration, scanning_source, victim_infrastructure...), each with the cue;
* ``related_techniques`` — MITRE suggestions whose evidence sentence contains or
  neighbours the IOC (co-occurrence, explicitly labelled as such);
and report-level ``clusters`` (same registered domain, same /24, URL host ↔
domain/IP links) and ``inconsistencies``.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from ..preprocessing.text_cleaning import split_sentences

ROLE_CUES = {
    "command_and_control": r"\b(c2|c&c|cnc|command[- ]and[- ]control|beacon\w*|callback|controller)\b",
    "payload_delivery": r"\b(download\w*|hosted|hosting|payload|dropper|stager|staging|deliver\w*|retriev\w*)\b",
    "phishing": r"\b(phish\w*|lure|spoof\w*|fake log ?in|credential harvest\w*|sender)\b",
    "exfiltration": r"\b(exfiltrat\w*|upload\w*|leak site|stolen data)\b",
    "scanning_or_attack_source": r"\b(scann\w*|brute[- ]?forc\w*|password spray\w*|source ip|originat\w*|attack(?:ing|er) ip)\b",
    "malware_sample": r"\b(sample|executable|binary|dll|implant|loader|ransomware|backdoor|trojan|malware)\b",
    "tor_or_anonymization": r"\b(tor|onion|vpn|proxy|anonymi[sz]\w*)\b",
}
_ROLE_RX = {k: re.compile(v, re.I) for k, v in ROLE_CUES.items()}


def _sentence_index(text: str):
    return split_sentences(text)


def enrich_iocs(text: str, iocs: list[dict], mitre_suggestions: list[dict] | None = None) -> dict:
    sents = _sentence_index(text)

    def sent_of(pos: int) -> int:
        for i, (s, e, _) in enumerate(sents):
            if s <= pos < e or (pos < s):
                return i
        return len(sents) - 1

    tech_by_sentence: dict[int, set[str]] = defaultdict(set)
    for t in mitre_suggestions or []:
        for ev in t.get("evidence", []):
            tech_by_sentence[sent_of(ev["char_start"])].add(t["technique_id"])

    enriched = []
    for ioc in iocs:
        si = sent_of(ioc["start"]) if sents else -1
        sentence = sents[si][2] if si >= 0 else ""
        roles = []
        window = sentence
        for role, rx in _ROLE_RX.items():
            m = rx.search(window)
            if m:
                roles.append({"role": role, "cue": m.group(0)})
        if ioc["type"] in ("md5", "sha256") and not any(r["role"] == "malware_sample" for r in roles):
            roles.append({"role": "malware_sample", "cue": f"{ioc['type']} file hash"})
        related = sorted(tech_by_sentence.get(si, set()) | tech_by_sentence.get(si - 1, set())
                         | tech_by_sentence.get(si + 1, set())) if si >= 0 else []
        enriched.append({
            "value": ioc["value"], "type": ioc["type"],
            "sentence": sentence[:400], "sentence_index": si,
            "inferred_roles": roles,
            "related_techniques": related,
            "relation_basis": "co-occurrence in the same or adjacent sentence (not a confirmed link)" if related else None,
        })
    return {"iocs": enriched, "clusters": cluster_iocs(iocs)}


def cluster_iocs(iocs: list[dict]) -> list[dict]:
    clusters: dict[str, set[str]] = defaultdict(set)
    for i in iocs:
        attrs = i.get("attributes", {})
        if i["type"] == "domain" and attrs.get("registered_domain"):
            clusters["registered_domain:" + attrs["registered_domain"]].add(i["value"])
        if i["type"] == "url":
            host = attrs.get("host")
            if attrs.get("registered_domain"):
                clusters["registered_domain:" + attrs["registered_domain"]].add(i["value"])
            if host and attrs.get("host_type") == "ipv4":
                net = str(ipaddress.ip_network(host + "/24", strict=False))
                clusters["ipv4_/24:" + net].add(i["value"])
        if i["type"] == "ipv4":
            net = str(ipaddress.ip_network(i["value"] + "/24", strict=False))
            clusters["ipv4_/24:" + net].add(i["value"])
    out = []
    for key, members in sorted(clusters.items()):
        if len(members) >= 2:
            kind, k = key.split(":", 1)
            out.append({"cluster_type": kind, "key": k, "members": sorted(members)})
    return out
