"""Loader for the official MITRE ATT&CK STIX 2.1 bundles.

Source: https://github.com/mitre-attack/attack-stix-data (version recorded in
every output). The 55 MB bundles are parsed once and condensed into a compact
JSON index (``data/processed/attack_kb_v<version>.json``) used at runtime.

ATT&CK® is a registered trademark of The MITRE Corporation. Use of ATT&CK is
subject to the ATT&CK Terms of Use (see data/raw/mitre/LICENSE.txt).
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

from ..config import get_settings

DOMAINS = ("enterprise", "mobile", "ics")
_MD_LINK = re.compile(r"\[([^\]]+)\]\(https?://attack\.mitre\.org/[^)]+\)")
_CITATION = re.compile(r"\(Citation:\s*([^)]*)\)")


@dataclass
class Technique:
    technique_id: str
    name: str
    description: str
    tactics: list[str]
    is_subtechnique: bool
    parent_id: str | None
    platforms: list[str]
    domain: str
    url: str
    stix_id: str


@dataclass
class Entity:
    """Group (intrusion-set), software (malware/tool) or campaign."""
    attack_id: str
    stix_id: str
    name: str
    type: str
    aliases: list[str]
    description: str
    domains: list[str]
    url: str


@dataclass
class Procedure:
    """A 'uses' relationship entity -> technique with its textual description."""
    relationship_id: str
    source_stix_id: str
    technique_id: str
    text: str
    citations: list[str] = field(default_factory=list)
    domain: str = "enterprise"


def clean_attack_markup(text: str) -> tuple[str, list[str]]:
    citations = _CITATION.findall(text or "")
    text = _CITATION.sub("", text or "")
    text = _MD_LINK.sub(r"\1", text)
    text = re.sub(r"<code>|</code>", "", text)
    return re.sub(r"\s+", " ", text).strip(), citations


def _ext_id(obj: dict) -> tuple[str | None, str | None]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack"):
            return ref.get("external_id"), ref.get("url")
    return None, None


def _alive(o: dict) -> bool:
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def build_index(attack_dir: Path, version: str) -> dict:
    techniques: dict[str, dict] = {}
    entities: dict[str, dict] = {}
    procedures: list[dict] = []
    tactics: dict[str, str] = {}
    sources = []
    for dom in DOMAINS:
        path = attack_dir / f"{dom}-attack-{version}.json"
        if not path.exists():
            continue
        raw = path.read_bytes()
        sources.append({"file": path.name, "sha256": hashlib.sha256(raw).hexdigest()})
        objs = json.loads(raw)["objects"]
        by_id = {o["id"]: o for o in objs}
        for o in objs:
            if o["type"] == "x-mitre-tactic" and _alive(o):
                tactics[o["x_mitre_shortname"]] = o["name"]
        for o in objs:
            if not _alive(o):
                continue
            if o["type"] == "attack-pattern":
                tid, url = _ext_id(o)
                if not tid:
                    continue
                desc, _ = clean_attack_markup(o.get("description", ""))
                t = Technique(
                    technique_id=tid, name=o["name"], description=desc,
                    tactics=[tactics.get(k["phase_name"], k["phase_name"]) for k in o.get("kill_chain_phases", [])],
                    is_subtechnique=bool(o.get("x_mitre_is_subtechnique")),
                    parent_id=tid.split(".")[0] if "." in tid else None,
                    platforms=o.get("x_mitre_platforms", []), domain=dom, url=url or "", stix_id=o["id"],
                )
                key = tid if tid not in techniques else f"{tid}@{dom}"
                techniques[key] = asdict(t)
            elif o["type"] in ("malware", "tool", "intrusion-set", "campaign"):
                aid, url = _ext_id(o)
                if not aid:
                    continue
                desc, _ = clean_attack_markup(o.get("description", ""))
                if o["id"] in entities:
                    entities[o["id"]]["domains"].append(dom)
                    continue
                entities[o["id"]] = asdict(Entity(
                    attack_id=aid, stix_id=o["id"], name=o["name"], type=o["type"],
                    aliases=sorted(set(o.get("aliases", []) + o.get("x_mitre_aliases", [])) - {o["name"]}),
                    description=desc, domains=[dom], url=url or "",
                ))
        for o in objs:
            if o["type"] != "relationship" or o.get("relationship_type") != "uses" or not _alive(o):
                continue
            tgt = by_id.get(o["target_ref"])
            src = by_id.get(o["source_ref"])
            if not tgt or not src or tgt["type"] != "attack-pattern" or not _alive(tgt) or not _alive(src):
                continue
            tid, _ = _ext_id(tgt)
            if not tid or not o.get("description"):
                continue
            text, cites = clean_attack_markup(o["description"])
            procedures.append(asdict(Procedure(o["id"], o["source_ref"], tid, text, cites, dom)))
        # entity -> entity "uses" (group uses software), useful for label propagation
    rel_uses_sw: list[list[str]] = []
    revoked_by: dict[str, str] = {}
    for dom in DOMAINS:
        path = attack_dir / f"{dom}-attack-{version}.json"
        if not path.exists():
            continue
        objs = json.loads(path.read_bytes())["objects"]
        by_id = {o["id"]: o for o in objs}
        for o in objs:  # revoked technique IDs -> successor (e.g. T1562.001 -> T1685 in v20)
            if o["type"] == "relationship" and o.get("relationship_type") == "revoked-by":
                src, tgt = by_id.get(o["source_ref"]), by_id.get(o["target_ref"])
                if src and tgt and src["type"] == tgt["type"] == "attack-pattern":
                    a, b = _ext_id(src)[0], _ext_id(tgt)[0]
                    if a and b and a != b:
                        revoked_by[a] = b
        for o in objs:
            if (o["type"] == "relationship" and o.get("relationship_type") == "uses" and _alive(o)
                    and o["source_ref"].split("--")[0] in ("intrusion-set", "campaign")
                    and o["target_ref"].split("--")[0] in ("malware", "tool")):
                rel_uses_sw.append([o["source_ref"], o["target_ref"]])
    return {
        "attack_version": version,
        "sources": sources,
        "tactics": tactics,
        "techniques": techniques,
        "entities": entities,
        "procedures": procedures,
        "entity_uses_software": rel_uses_sw,
        "revoked_by": revoked_by,
    }


class AttackKnowledgeBase:
    def __init__(self, index: dict) -> None:
        self.index = index
        self.version: str = index["attack_version"]
        self.techniques: dict[str, dict] = {
            k: v for k, v in index["techniques"].items() if "@" not in k
        }
        self.entities: dict[str, dict] = index["entities"]
        self.procedures: list[dict] = index["procedures"]

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(cls, attack_dir: Path | None = None, version: str | None = None,
             cache_dir: Path | None = None) -> "AttackKnowledgeBase":
        s = get_settings()
        attack_dir = attack_dir or s.attack_dir
        version = version or s.attack_version
        cache_dir = cache_dir or (s.data_dir / "processed")
        cache = cache_dir / f"attack_kb_v{version}.json"
        if cache.exists():
            return cls(json.loads(cache.read_text("utf-8")))
        if not any((attack_dir / f"{d}-attack-{version}.json").exists() for d in DOMAINS):
            raise FileNotFoundError(
                f"ATT&CK v{version} not found in {attack_dir}. Run scripts/download_attack.py first."
            )
        index = build_index(attack_dir, version)
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(index, ensure_ascii=False), "utf-8")
        return cls(index)

    # ------------------------------------------------------------------ queries
    def resolve(self, technique_id: str) -> str | None:
        """Current ID for ``technique_id`` (follows revoked-by chains); None if unknown."""
        tid = technique_id.upper()
        seen = set()
        while tid not in self.techniques and tid in self.index.get("revoked_by", {}) and tid not in seen:
            seen.add(tid)
            tid = self.index["revoked_by"][tid]
        return tid if tid in self.techniques else None

    def technique(self, technique_id: str) -> dict | None:
        return self.techniques.get(technique_id.upper())

    def name(self, technique_id: str) -> str:
        t = self.technique(technique_id)
        return t["name"] if t else technique_id

    def full_name(self, technique_id: str) -> str:
        t = self.technique(technique_id)
        if not t:
            return technique_id
        if t["parent_id"] and t["parent_id"] in self.techniques:
            return f"{self.techniques[t['parent_id']]['name']}: {t['name']}"
        return t["name"]

    def source_reference(self) -> dict:
        return {
            "name": "MITRE ATT&CK",
            "version": self.version,
            "url": "https://attack.mitre.org/",
            "stix_source": "https://github.com/mitre-attack/attack-stix-data",
            "files": self.index.get("sources", []),
        }


@lru_cache(maxsize=2)
def get_knowledge_base(version: str | None = None) -> AttackKnowledgeBase:
    return AttackKnowledgeBase.load(version=version)
