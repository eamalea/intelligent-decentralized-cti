"""Correspondance rapport de la plateforme <-> événement MISP (voir docs/MISP.md)."""
from __future__ import annotations

import base64
from datetime import date
from io import BytesIO

from pymisp import MISPEvent

IOC_TYPES = {"ipv4": "ip-dst", "domain": "domain", "url": "url", "md5": "md5", "sha256": "sha256"}
CATEGORIES = {"ipv4": "Network activity", "domain": "Network activity", "url": "Network activity",
              "md5": "Payload delivery", "sha256": "Payload delivery"}
REPORT_ID_COMMENT = "cti-platform:report_id"
CANONICAL_SUFFIX = ".canonical.json"


def build_event(report: dict, canonical: bytes) -> MISPEvent:
    analysis = report["analysis"]
    rid = report["report_id"]
    event = MISPEvent()
    event.info = f"[{rid}] {report['title']}"
    event.distribution = 0  # l'organisation seule ; élargir est une décision humaine
    event.threat_level_id = 4  # indéfini : la plateforme ne juge pas la gravité
    event.analysis = 1  # en cours : la validation collaborative vient après
    event.date = report["published_at"] or date.today().isoformat()

    event.add_attribute("text", rid, category="Internal reference", comment=REPORT_ID_COMMENT, to_ids=False)
    event.add_attribute("text", f"Organisation {report['owner']}", category="Internal reference",
                        comment="cti-platform:submitter", to_ids=False)
    if report["source"]:
        event.add_attribute("text", report["source"], category="Internal reference",
                            comment="cti-platform:source", to_ids=False)
    if report["source_url"]:
        event.add_attribute("link", report["source_url"], category="External analysis",
                            comment="cti-platform:source_url", to_ids=False)
    for ioc in analysis["iocs"]:
        suspect = ioc["suspected_false_positive"]
        comment = f"confiance {ioc['confidence']:.2f}"
        if suspect:
            comment += " ; à vérifier : " + ", ".join(ioc["reasons"])
        # to_ids=False : un indicateur douteux ne doit pas alimenter une détection automatique
        event.add_attribute(IOC_TYPES[ioc["type"]], ioc["value"], category=CATEGORIES[ioc["type"]],
                            to_ids=not suspect, comment=comment)
    event.add_attribute("attachment", rid + CANONICAL_SUFFIX, category="External analysis",
                        data=BytesIO(canonical), comment="cti-platform:canonical", to_ids=False)

    event.add_tag(f'cti-platform:category="{analysis["category"]}"')
    event.add_tag("tlp:amber")
    if report["is_synthetic"]:
        event.add_tag('cti-platform:data="synthetic"')
    for technique in analysis["mitre"]:
        name = technique["technique_name"].split(": ", 1)[-1]  # le galaxy MISP utilise le nom court
        event.add_tag(f'misp-galaxy:mitre-attack-pattern="{name} - {technique["technique_id"]}"')
    return event


def normalize_event(raw: dict) -> dict:
    """Réduit la réponse JSON de MISP aux champs utilisés par la plateforme."""
    event = raw.get("Event", raw)
    attributes = [{k: a.get(k) for k in ("type", "category", "value", "to_ids", "comment")}
                  for a in event.get("Attribute", [])]
    tags = {t["name"] for t in event.get("Tag", [])}
    # MISP range les tags misp-galaxy reconnus dans Galaxy et peut les retirer de Tag.
    for galaxy in event.get("Galaxy", []):
        tags |= {c["tag_name"] for c in galaxy.get("GalaxyCluster", []) if c.get("tag_name")}
    return {
        "event_id": str(event["id"]), "uuid": event["uuid"], "info": event["info"], "date": str(event["date"]),
        "attributes": attributes, "tags": sorted(tags),
        "report_id": next((a["value"] for a in attributes if a["comment"] == REPORT_ID_COMMENT), None),
    }


def decode_attachment(data: str | None) -> bytes | None:
    return base64.b64decode(data) if data else None
