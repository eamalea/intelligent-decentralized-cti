"""Construction of the P1 CTI corpus.

Three clearly separated sources (field ``source_type``):

1. ``attack_procedures`` — real text from MITRE ATT&CK v20.1 procedure examples
   (each sentence is MITRE's summary of a cited public CTI report). phishing and
   vulnerability_exploitation follow MITRE's technique mapping; ransomware and
   malware follow the software entity (see labeling.py).
2. ``cisa_advisory`` — real, full-length CISA Cybersecurity Advisories
   (public domain). Gold techniques and IOCs come from the *authors* (technique
   IDs cited in the advisory, IOCs in the published STIX file). Category labels
   were assigned by the P1 developer from the advisory title/summary
   (``data/annotations/cisa_labels.csv``) and must be reviewed by the team.
   Used ONLY as an external test set.
3. ``synthetic`` — hand-written IOC test sentences (gold by construction),
   clearly identified, used only to test the IOC extractor.
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from ..labels import CATEGORIES
from ..mitre.knowledge_base import AttackKnowledgeBase
from .labeling import RANSOM_IMPACT_TECHNIQUES, base_technique, label_entity, sentence_category

COLLECTION_DATE = "2026-12-15"
TECH_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


# ----------------------------------------------------------------------------- utils
class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[max(ra, rb)] = min(ra, rb)


def _norm(text: str) -> str:
    return re.sub(r"\W+", " ", text.lower()).strip()


def name_stem(name: str) -> str:
    s = name.lower()
    s = re.sub(r"\b(?:ransomware|malware|backdoor|loader|stealer|rat|group|team|spider|bear|panda|kitten)\b", " ", s)
    s = re.sub(r"[\s._-]*(?:v?\d+(?:\.\d+)*)\s*$", "", s.strip())
    return re.sub(r"[^a-z0-9]", "", s)


def load_overrides(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    with path.open(encoding="utf-8") as fh:
        return {r["attack_id"]: r for r in csv.DictReader(fh)}


# ------------------------------------------------------------------ entity labels
def label_all_entities(kb: AttackKnowledgeBase, overrides: dict[str, dict]) -> dict[str, dict]:
    labels = {sid: label_entity(e) for sid, e in kb.entities.items()}
    for sid, lab in labels.items():
        ov = overrides.get(lab["attack_id"])
        if ov:
            lab["rule_before_override"] = lab["rule"]
            lab["category_before_override"] = lab["category"]
            if ov["category"] == "EXCLUDE":
                lab["category"], lab["annotation_status"] = None, "excluded"
            else:
                lab["category"], lab["annotation_status"] = ov["category"], "reviewed_override"
            lab["rule"] = "manual_override: " + ov["rationale"]
    return labels


# ---------------------------------------------------------------- ATT&CK documents
def _mask_subject(text: str, names: list[str], placeholder: str) -> str:
    for n in sorted({n for n in names if n and len(n) >= 3}, key=len, reverse=True):
        text = re.sub(rf"(?<![\w-]){re.escape(n)}(?![\w-])", placeholder, text)
    return text


def build_attack_documents(kb: AttackKnowledgeBase, labels: dict[str, dict], seed: int = 13,
                           max_ransomware_docs: int = 5,
                           excluded_citation_ids: set[str] | None = None) -> tuple[list[dict], dict]:
    """Build short excerpts (1-4 sentences) for the four categories.

    * phishing / vulnerability_exploitation: an entity's sentences mapped by
      MITRE to the corresponding technique family, up to 3 per document;
    * ransomware: 2-4 sentences of one ransomware, at least one describing its
      impact (encryption, recovery inhibition, service stop, extortion);
    * malware: one document of 1-4 sentences per non-ransomware malware.

    The subject is masked by the SAME neutral words in every category ("the
    threat"), otherwise "the malware" / "the threat actor" would give the label
    away. Phishing/exploitation sentences are never used in the other classes.
    """
    rng = random.Random(seed)
    excluded_citation_ids = {c.upper() for c in (excluded_citation_ids or set())}
    by_entity: dict[str, list[dict]] = defaultdict(list)
    n_dropped_citation = 0
    for p in kb.procedures:
        cites = " ".join(p.get("citations", [])).upper()
        if excluded_citation_ids and any(cid in cites for cid in excluded_citation_ids):
            n_dropped_citation += 1  # derived from an external-test advisory -> leakage
            continue
        by_entity[p["source_stix_id"]].append(p)

    docs: list[dict] = []

    def add(ent: dict, category: str, chunk: list[dict], k: int, status: str, rule: str) -> None:
        text = " ".join(c["masked"].rstrip().rstrip(".") + "." for c in chunk)
        docs.append({
            "report_id": f"attack-{ent['attack_id']}-{category}-{k:02d}",
            "report_text": text,
            "threat_category": category,
            "extracted_iocs": [],
            "mitre_techniques": sorted({c["technique_id"] for c in chunk}),
            "source": f"MITRE ATT&CK v{kb.version} procedure examples ({'/'.join(ent['domains'])})",
            "source_type": "attack_procedures",
            "provenance": {
                "entity_attack_id": ent["attack_id"], "entity_name": ent["name"], "entity_type": ent["type"],
                "entity_url": ent["url"], "relationship_ids": [c["relationship_id"] for c in chunk],
                "cited_reports": sorted({x for c in chunk for x in c.get("citations", [])}),
                "label_rule": rule, "subject_name_masked": True,
            },
            "collection_date": COLLECTION_DATE,
            "annotation_status": status,
            "is_synthetic": False,
            "entity_stix_id": ent["stix_id"],
        })

    for sid, procs in sorted(by_entity.items()):
        ent = kb.entities.get(sid)
        if not ent:
            continue
        seen, pools = set(), defaultdict(list)
        for p in procs:
            masked = _mask_subject(p["text"], [ent["name"], *ent["aliases"]], "the threat")
            key = _norm(masked)
            if not key or key in seen:
                continue
            seen.add(key)
            pools[sentence_category(p["technique_id"]) or "other"].append({**p, "masked": masked})
        for cat in ("phishing", "vulnerability_exploitation"):
            items = pools[cat]
            rng.shuffle(items)
            for k, i in enumerate(range(0, len(items), 3)):
                add(ent, cat, items[i:i + 3], k, "mitre_technique_mapping",
                    "MITRE mapped these sentences to a technique of this family")
        lab = labels.get(sid)
        if not lab or lab["category"] not in ("ransomware", "malware"):
            continue
        items = pools["other"]
        rng.shuffle(items)
        if lab["category"] == "malware":
            if items:
                add(ent, "malware", items[:rng.randint(1, 4)], 0, lab["annotation_status"], lab["rule"])
            continue
        impact = [c for c in items if base_technique(c["technique_id"]) in RANSOM_IMPACT_TECHNIQUES]
        rest = [c for c in items if base_technique(c["technique_id"]) not in RANSOM_IMPACT_TECHNIQUES]
        for k, first in enumerate(impact[:max_ransomware_docs]):
            n_extra = min(rng.randint(1, 3), len(rest))
            chunk = [first] + [rest.pop() for _ in range(n_extra)]
            rng.shuffle(chunk)
            add(ent, "ransomware", chunk, k, lab["annotation_status"], lab["rule"])
    return docs, {"n_procedures_dropped_cited_external_test": n_dropped_citation}


def build_definition_documents(kb: AttackKnowledgeBase, labels: dict[str, dict], docs: list[dict],
                               max_per_category: int = 150, seed: int = 13) -> list[dict]:
    """Definitional texts added to the TRAINING split only.

    Procedure sentences describe behaviour and almost never *name* the subject
    ("ransomware", "vulnerability"), whereas reports do so in their title and
    summary. Official ATT&CK descriptions supply that vocabulary: descriptions
    of training ransomware/malware, and of the phishing/exploitation techniques.
    They are never evaluated on (the ransomware rule reads these descriptions).
    """
    rng = random.Random(seed)
    group_of = {d["entity_stix_id"]: d["group_id"] for d in docs if d["split"] == "train"}
    pools: dict[str, list[dict]] = defaultdict(list)

    def add(cat: str, sid: str, group: str, attack_id: str, name: str, url: str, text: str, k: int) -> None:
        pools[cat].append({
            "report_id": f"attack-def-{attack_id}-{k:02d}", "report_text": text, "threat_category": cat,
            "extracted_iocs": [], "mitre_techniques": [],
            "source": f"MITRE ATT&CK v{kb.version} official description", "source_type": "attack_description",
            "provenance": {"entity_attack_id": attack_id, "entity_name": name, "entity_url": url,
                           "label_rule": "definition text, training only"},
            "collection_date": COLLECTION_DATE, "annotation_status": "definition_training_only",
            "is_synthetic": False, "entity_stix_id": sid, "group_id": group, "split": "train",
        })

    for sid, group in sorted(group_of.items()):
        lab, ent = labels.get(sid), kb.entities[sid]
        if lab and lab["category"] in ("ransomware", "malware") and ent["description"]:
            text = _mask_subject(ent["description"], [ent["name"], *ent["aliases"]], "the threat")
            add(lab["category"], sid, group, ent["attack_id"], ent["name"], ent["url"], text[:900], 0)
    for tid, t in sorted(kb.techniques.items()):
        cat = sentence_category(tid)
        if not cat or not t["description"]:
            continue
        sents = re.split(r"(?<=[.!?])\s+", t["description"])
        for k, i in enumerate(range(0, len(sents), 3)):
            add(cat, t["stix_id"], f"technique-{tid}", tid, t["name"], t["url"], " ".join(sents[i:i + 3]), k)
    out = []
    for cat in sorted(pools):
        rng.shuffle(pools[cat])
        out += pools[cat][:max_per_category]
    return out


# ------------------------------------------------------------ grouping & splitting
def near_duplicate_pairs(texts: list[str], threshold: float = 0.8) -> list[tuple[int, int, float]]:
    """Cosine similarity on TF-IDF of word 1-3 grams (shingling); returns pairs >= threshold."""
    from sklearn.feature_extraction.text import TfidfVectorizer

    vec = TfidfVectorizer(ngram_range=(1, 3), min_df=1, sublinear_tf=True)
    X = vec.fit_transform(texts)
    pairs = []
    step = 2000
    for s in range(0, X.shape[0], step):
        sims = (X[s:s + step] @ X.T).tocoo()
        for i, j, v in zip(sims.row, sims.col, sims.data):
            gi = i + s
            if gi < j and v >= threshold:
                pairs.append((gi, int(j), float(v)))
    return pairs


def assign_groups(docs: list[dict], kb: AttackKnowledgeBase, near_dups: list[tuple[int, int, float]]) -> dict:
    uf = UnionFind()
    for d in docs:
        uf.find(d["entity_stix_id"])
    ents = {d["entity_stix_id"] for d in docs}
    # (a) same name stem / shared alias  -> same family
    stem_to: dict[str, str] = {}
    for sid in ents:
        e = kb.entities[sid]
        for n in [e["name"], *e["aliases"]]:
            st = name_stem(n)
            if len(st) >= 4:
                if st in stem_to:
                    uf.union(sid, stem_to[st])
                else:
                    stem_to[st] = sid
    # (b) software used by exactly one group/campaign -> same family as its user
    users: dict[str, set[str]] = defaultdict(set)
    for src, tgt in kb.index["entity_uses_software"]:
        users[tgt].add(src)
    n_exclusive = 0
    for sw, us in users.items():
        if sw in ents and len(us) == 1:
            u = next(iter(us))
            if u in ents:
                uf.union(sw, u)
                n_exclusive += 1
    # (c) near-duplicate documents across entities
    n_cross = 0
    for i, j, _ in near_dups:
        a, b = docs[i]["entity_stix_id"], docs[j]["entity_stix_id"]
        if a != b:
            uf.union(a, b)
            n_cross += 1
    for d in docs:
        d["group_id"] = "grp-" + hashlib.sha1(uf.find(d["entity_stix_id"]).encode()).hexdigest()[:10]
    return {"n_groups": len({d["group_id"] for d in docs}), "n_exclusive_software_links": n_exclusive,
            "n_cross_entity_near_duplicate_pairs": n_cross}


def group_stratified_split(docs: list[dict], ratios=(0.70, 0.15, 0.15), seed: int = 13) -> None:
    """Assign every *group* (never a single document) to train/val/test.

    Greedy balancing per category: groups are processed largest-first and put in
    the split whose share of that category is furthest below its target.
    """
    rng = random.Random(seed)
    groups: dict[str, list[dict]] = defaultdict(list)
    for d in docs:
        groups[d["group_id"]].append(d)
    names = ("train", "val", "test")
    totals = Counter(d["threat_category"] for d in docs)
    current = {n: Counter() for n in names}
    order = list(groups.items())
    rng.shuffle(order)
    order.sort(key=lambda kv: len(kv[1]), reverse=True)
    for gid, gdocs in order:
        cats = Counter(d["threat_category"] for d in gdocs)  # a group may cover several categories
        deficits = [sum(m / len(gdocs) * (ratios[k] - current[n][c] / max(1, totals[c])) / ratios[k]
                        for c, m in cats.items()) for k, n in enumerate(names)]
        target = names[int(np.argmax(deficits))]
        for d in gdocs:
            d["split"] = target
            current[target][d["threat_category"]] += 1


def leakage_report(docs: list[dict]) -> dict:
    from sklearn.feature_extraction.text import TfidfVectorizer

    train = [d for d in docs if d["split"] == "train"]
    rep: dict = {}
    vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True).fit([d["report_text"] for d in train])
    Xtr = vec.transform([d["report_text"] for d in train])
    for split in ("val", "test"):
        part = [d for d in docs if d["split"] == split]
        if not part:
            continue
        Xs = vec.transform([d["report_text"] for d in part])
        mx = (Xs @ Xtr.T).max(axis=1).toarray().ravel()
        tr_groups = {d["group_id"] for d in train}
        tr_ents = {d["entity_stix_id"] for d in train}
        rep[split] = {
            "n_docs": len(part),
            "group_overlap_with_train": len({d["group_id"] for d in part} & tr_groups),
            "entity_overlap_with_train": len({d["entity_stix_id"] for d in part} & tr_ents),
            "max_cosine_to_train_p50": float(np.median(mx)),
            "max_cosine_to_train_p95": float(np.percentile(mx, 95)),
            "n_docs_cosine_ge_0.8": int((mx >= 0.8).sum()),
        }
    return rep


# ------------------------------------------------------------------ CISA external
_CISA_END = re.compile(r"\n(?:This product is provided subject to this Notification|Tags\n|Please share your thoughts|"
                       r"Related Advisories)")
_CISA_HEADER = re.compile(r"^(?:Cybersecurity Advisory|Release Date|Alert Code|Related topics:|AA\d{2}-\d{3}[A-Z]|"
                          r"[A-Z][a-z]+ \d{1,2}, \d{4}|,|Cyber Threats and Response|Multifactor Authentication|"
                          r"Cybersecurity Best Practices)\s*$")
_CISA_BANNER = re.compile(r"^\s*Archived Content\s.*?policy or programs\.\s*", re.S)
_CISA_META = re.compile(r"^(?:Last Revised|Alert Code|AA\d{2}-\d{3}[A-Z]|[A-Z][a-z]+ \d{1,2}, \d{4})\s*$")
_DATE = re.compile(r"Release Date\s+([A-Z][a-z]+ \d{1,2}, \d{4})")


def clean_cisa_text(text: str) -> str:
    m = _CISA_END.search(text)
    if m:
        text = text[:m.start()]
    lines = _CISA_BANNER.sub("", text).splitlines()
    lines = [ln for i, ln in enumerate(lines) if i >= 25 or not _CISA_META.match(ln.strip())]
    out, in_header = [], True
    for ln in lines:
        if in_header and (not ln.strip() or _CISA_HEADER.match(ln.strip())):
            continue
        in_header = False
        out.append(ln)
    return "\n".join(out).strip()


def mask_attack_references(text: str, kb: AttackKnowledgeBase, gold: set[str]) -> str:
    """Remove explicit technique IDs and the official names of the gold techniques
    when they appear next to an ID (ATT&CK tables), for the *implicit* mapping
    evaluation setting."""
    names = sorted({kb.name(t) for t in gold} | {kb.full_name(t) for t in gold}, key=len, reverse=True)
    # every official technique name (of ANY technique, so that masking reveals nothing about the gold)
    all_names = {kb.name(t).lower() for t in kb.techniques} | {kb.full_name(t).lower() for t in kb.techniques}
    out_lines = []
    for ln in text.splitlines():
        cell = ln.strip().lstrip("|").strip().rstrip("|").strip().lower()
        if cell in all_names or re.search(r"ATT&CK (?:Techniques|Tactics)\b", ln):
            out_lines.append("")  # ATT&CK table cell / caption
            continue
        if TECH_ID.search(ln):
            for n in names:
                ln = re.sub(rf"(?<!\w){re.escape(n)}(?!\w)", " ", ln, flags=re.I)
            ln = TECH_ID.sub(" ", ln)
            ln = re.sub(r"\[\s*[,\s]*\]|\(\s*[,\s]*\)", " ", ln)
        out_lines.append(ln)
    return "\n".join(out_lines)


def build_cisa_external(raw_jsonl: Path, labels_csv: Path, kb: AttackKnowledgeBase) -> list[dict]:
    with labels_csv.open(encoding="utf-8") as fh:
        labmap = {r["advisory_id"]: r for r in csv.DictReader(fh)}
    out = []
    for line in raw_jsonl.read_text("utf-8").splitlines():
        rec = json.loads(line)
        lab = labmap.get(rec["advisory_id"])
        if lab is None:
            continue
        raw_text = rec["text"]
        date_m = _DATE.search(raw_text)
        text = clean_cisa_text(raw_text)
        # IDs cited by the authors, resolved to ATT&CK v20.1 (revoked IDs -> successor)
        gold_t = sorted({kb.resolve(t) for t in TECH_ID.findall(text) if kb.resolve(t)})
        out.append({
            "report_id": f"cisa-{rec['advisory_id'].lower()}",
            "report_text": text,
            "report_text_masked": mask_attack_references(text, kb, set(gold_t)),
            "threat_category": lab["category"] if lab["category"] in CATEGORIES else None,
            "category_rationale": lab["rationale"],
            "extracted_iocs": [{"type": k, "value": v} for k, vs in rec["stix_iocs"].items() for v in vs],
            "mitre_techniques": gold_t,
            "source": f"CISA Cybersecurity Advisory {rec['advisory_id']}: {rec['title']}",
            "source_type": "cisa_advisory",
            "provenance": {
                "url": rec["url"], "release_date": date_m.group(1) if date_m else None,
                "page_sha256": rec["page_sha256"], "stix_files": rec["stix_files"],
                "retrieved_at": rec["retrieved_at"], "license": "U.S. Government work (public domain, 17 U.S.C. 105)",
                "mitre_gold_origin": "technique IDs cited by the advisory authors",
                "ioc_gold_origin": "author-published STIX file" if rec["stix_files"] else "none published",
            },
            "collection_date": COLLECTION_DATE,
            "annotation_status": ("developer_labeled_needs_review" if lab["category"] in CATEGORIES
                                  else "excluded_from_classification"),
            "is_synthetic": False,
            "split": "external_test",
        })
    return out


# ------------------------------------------------------------------ synthetic IOC
def synthetic_ioc_cases() -> list[dict]:
    """Hand-written IOC test cases (synthetic, gold by construction).

    Values use reserved/test-like or clearly fake material where a *false
    positive* is expected, and syntactically valid random-looking values for
    positives. None of these indicators is real threat intelligence.
    """
    cases = [
        ("syn-001", "The loader beaconed to hxxps://update-check[.]net/api/v2/ping every 60s.",
         [("url", "https://update-check.net/api/v2/ping")]),
        ("syn-002", "C2 server: 45.137.21[.]9 on port 8443 (45.137.21.9:8443).",
         [("ipv4", "45.137.21.9")]),
        ("syn-003", "Payload SHA256 9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4 was dropped.",
         [("sha256", "9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4")]),
        ("syn-004", "MD5: 5d41402abc4b2a76b9719d911017c592 (dropper).",
         [("md5", "5d41402abc4b2a76b9719d911017c592")]),
        ("syn-005", "Phishing pages were hosted on login-secure-portal[.]com and m1crosoft-support(.)xyz.",
         [("domain", "login-secure-portal.com"), ("domain", "m1crosoft-support.xyz")]),
        ("syn-006", "The tool version 2.10.4.1 was observed; build 10.0.19041.1 of Windows.", []),
        ("syn-007", "Lateral movement used 10.10.5.20 and 192.168.1.15 inside the victim LAN.", []),
        ("syn-008", "The attachment invoice.pdf.exe and the script run.ps1 were executed.", []),
        ("syn-009", "PowerShell called System.Net.WebClient and WScript.Shell to download the next stage.", []),
        ("syn-010", "Hash 00000000000000000000000000000000 is a placeholder, not an indicator.", []),
        ("syn-011", "Exfiltration to http://203.0.113.50/upload is shown as a documentation example.", []),
        ("syn-012", "Downloads came from hxxp://198[.]51[.]100[.]7/a.sh and hxxp://91.92.240[.]11/x86.",
         [("url", "http://91.92.240.11/x86")]),
        ("syn-013", "Second-stage URL: hxxps[:]//cdn-delivery[.]top/files/stage2.bin, contacted via TLS.",
         [("url", "https://cdn-delivery.top/files/stage2.bin")]),
        ("syn-014", "The SHA-1 3b18e512dba79e4c8300dd08aeb37f8e728b8dad is not in scope; sha256 is "
                    "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae.",
         [("sha256", "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae")]),
        ("syn-015", "IP 256.10.10.10 is invalid and 1.2.3 is incomplete; 77.83.247[.]81 is the real C2.",
         [("ipv4", "77.83.247.81")]),
        ("syn-016", "See the vendor blog at https://www.microsoft.com/security/blog for background.", []),
        ("syn-017", "Domains (defanged): bad-actor[.]ru, evil-cdn[.]xyz, evil-cdn[.]xyz (duplicate).",
         [("domain", "bad-actor.ru"), ("domain", "evil-cdn.xyz")]),
        ("syn-018", "The URL (http://malware-drop.club/p.php?id=7) was embedded in the macro.",
         [("url", "http://malware-drop.club/p.php?id=7")]),
        ("syn-019", "Observed hash: 9F2C3A1B7D4E5F60718293A4B5C6D7E8F9A0B1C2D3E4F5A6B7C8D9E0F1A2B3C4.",
         [("sha256", "9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4")]),
        ("syn-020", "Contact the team at soc@example.org; malicious sender noreply@payr0ll-update.com.",
         [("domain", "payr0ll-update.com")]),
        ("syn-021", "A 64-character value 9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5 is too long.", []),
        ("syn-022", "Beacon to 185.220.101[.]4. Then to 185.220.101.4 again.", [("ipv4", "185.220.101.4")]),
        ("syn-023", "Tasks were scheduled with schtasks.exe and files staged in C:\\Users\\Public\\data.zip.", []),
        ("syn-024", "The implant resolved api.telemetry-sync[.]io and posted to hxxps://api.telemetry-sync[.]io/v1/collect.",
         [("domain", "api.telemetry-sync.io"), ("url", "https://api.telemetry-sync.io/v1/collect")]),
        ("syn-025", "Mixed defanging: hxxp://kx-update[.]com/gate and http://kx-update.com/gate.",
         [("url", "http://kx-update.com/gate")]),
    ]
    return [{
        "report_id": rid, "report_text": text, "threat_category": None,
        "extracted_iocs": [{"type": t, "value": v} for t, v in gold],
        "mitre_techniques": [], "source": "synthetic (hand-written by P1 developer)", "source_type": "synthetic",
        "provenance": {"note": "synthetic test case; indicators are not real threat intelligence"},
        "collection_date": COLLECTION_DATE, "annotation_status": "gold_synthetic", "is_synthetic": True,
        "split": "ioc_test",
    } for rid, text, gold in cases]
