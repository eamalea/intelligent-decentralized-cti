"""Construit data/annotated et data/splits au format du cahier des charges (déterministe).

    python scripts/build_corpus.py

80 rapports (20 par catégorie) tirés du corpus sourcé de p1_ai : extraits MITRE ATT&CK et avis CISA.
Aucun texte n'est inventé ici. Les avis CISA, jamais utilisés pour l'entraînement, vont tous dans « test ».
"""
from __future__ import annotations

import csv
import itertools
import json
import random
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "p1_ai"))

from cti_ai.evaluation.ioc_eval import gold_in_text, normalize_gold  # noqa: E402
from cti_ai.labels import CATEGORIES  # noqa: E402
from cti_ai.preprocessing.text_cleaning import refang  # noqa: E402

SEED = 13
PER_CATEGORY = 20
SPLITS = {"train": 12, "validation": 4, "test": 4}
# Avis CISA retenus : ceux qui partagent des IOC publiés, puis des avis avec IOC, puis les rares avis de phishing.
CISA = {
    "phishing": ["aa20-099a", "aa20-225a", "aa20-227a", "aa21-148a", "aa23-025a", "aa26-204a"],
    "ransomware": ["aa22-187a", "aa23-040a", "aa22-249a", "aa23-319a", "aa25-203a", "aa23-158a"],
    "malware": ["aa23-187a", "aa22-108a", "aa23-242a", "aa20-209a"],
    "vulnerability_exploitation": ["aa23-131a", "aa23-201a", "aa21-336a", "aa24-060b"],
}


def read(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text("utf-8").splitlines() if line.strip()]


def write(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), "utf-8", newline="\n")


def write_csv(path: Path, header: list[str], rows: list[tuple]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)


def iso_date(value: str | None) -> str | None:
    return datetime.strptime(value, "%B %d, %Y").date().isoformat() if value else None


def convert(row: dict, split: str) -> dict:
    cisa = row["source_type"] == "cisa_advisory"
    provenance = row["provenance"]
    title = (row["source"].split(": ", 1)[-1] if cisa
             else f"{provenance['entity_name']} ({provenance['entity_attack_id']}) - {row['threat_category']}")
    return {
        "report_id": row["report_id"], "title": title, "text": row["report_text"], "category": row["threat_category"],
        "mitre_techniques": row["mitre_techniques"], "source": row["source"],
        "source_url": provenance.get("url") or provenance.get("entity_url"),
        "published_at": iso_date(provenance.get("release_date")), "collected_at": row["collection_date"], "language": "en",
        "annotation_status": row["annotation_status"], "ambiguous": False, "is_synthetic": row["is_synthetic"],
        "campaign_id": row.get("group_id"), "split": split,
    }


def main() -> int:
    rng = random.Random(SEED)
    base = ROOT / "p1_ai" / "data" / "splits"
    cisa = {r["report_id"]: r for r in read(base / "external_test_cisa.jsonl")}
    attack = {"train": read(base / "train.jsonl"), "validation": read(base / "val.jsonl"),
              "test": read(base / "test.jsonl")}

    chosen: list[tuple[dict, str]] = []
    for category in CATEGORIES:
        advisories = [cisa[f"cisa-{x}"] for x in CISA[category]]
        assert all(a["threat_category"] == category for a in advisories)
        chosen += [(a, "test") for a in advisories]
        sizes = {"validation": SPLITS["validation"], "test": max(0, SPLITS["test"] - len(advisories))}
        sizes["train"] = PER_CATEGORY - sizes["validation"] - sizes["test"] - len(advisories)
        for split, size in sizes.items():
            pool = [r for r in attack[split] if r["threat_category"] == category
                    and r["source_type"] == "attack_procedures" and len(r["report_text"]) >= 150]
            groups = defaultdict(list)
            for row in pool:
                groups[row["group_id"]].append(row)
            picked: list[dict] = []
            if split == "train":  # quelques paires décrivant la même menace, pour évaluer la corrélation
                pairs = {}
                for group in sorted(groups):
                    by_entity = defaultdict(list)
                    for row in groups[group]:
                        by_entity[row["provenance"]["entity_attack_id"]].append(row)
                    pair = next((rows[:2] for _, rows in sorted(by_entity.items()) if len(rows) >= 2), None)
                    if pair:
                        pairs[group] = pair
                for group in rng.sample(sorted(pairs), min(4, len(pairs))):
                    picked += pairs[group]
                    groups.pop(group)
            for group in rng.sample(sorted(groups), size - len(picked)):
                picked.append(rng.choice(groups[group]))
            chosen += [(row, split) for row in picked]

    reports = [convert(row, split) for row, split in chosen]
    iocs: dict[str, set[tuple[str, str]]] = {}
    for row, _ in chosen:
        text = refang(row["report_text"]).lower()
        gold = {(g["type"], normalize_gold(g["type"], g["value"])) for g in row["extracted_iocs"]
                if row["source_type"] == "cisa_advisory"}
        iocs[row["report_id"]] = {(t, v) for t, v in gold if v and gold_in_text(t, v, text)}

    entity = {row["report_id"]: row["provenance"].get("entity_attack_id") for row, _ in chosen}
    relations = []
    for a, b in itertools.combinations(reports, 2):
        common = iocs[a["report_id"]] & iocs[b["report_id"]]
        kind = evidence = None
        if common:
            types = {t for t, _ in common}
            kind = "shared_hash" if types & {"md5", "sha256"} else f"shared_{min(types)}"
            evidence = " ".join(sorted(v for _, v in common)[:3])
        elif entity[a["report_id"]] and entity[a["report_id"]] == entity[b["report_id"]]:
            kind, evidence = "same_threat", f"même objet ATT&CK {entity[a['report_id']]}"
        if kind:
            relations.append((a["report_id"], b["report_id"], kind, 1, evidence))
    # Négatifs difficiles : même catégorie, mais aucun IOC commun et campagnes différentes.
    positives = {(r[0], r[1]) for r in relations}
    candidates = [(a, b) for a, b in itertools.combinations(reports, 2)
                  if a["category"] == b["category"] and (a["report_id"], b["report_id"]) not in positives
                  and a["split"] == b["split"] and (not a["campaign_id"] or a["campaign_id"] != b["campaign_id"])]
    for a, b in rng.sample(candidates, 3 * len(positives)):
        relations.append((a["report_id"], b["report_id"], "none", 0, "aucun IOC annoté commun, groupes ATT&CK différents"))

    annotated = ROOT / "data" / "annotated"
    write(annotated / "reports.jsonl", reports)
    for split in SPLITS:
        write(ROOT / "data" / "splits" / f"{split}.jsonl", [r for r in reports if r["split"] == split])
    write_csv(annotated / "iocs.csv", ["report_id", "ioc_type", "ioc_value", "malicious_label"],
              [(rid, t, v, "malicious") for rid in iocs for t, v in sorted(iocs[rid])])
    write_csv(annotated / "relations.csv", ["report_id_1", "report_id_2", "relation_type", "relation_label",
                                            "evidence"], relations)

    campaigns = defaultdict(set)
    for r in reports:
        if r["campaign_id"]:
            campaigns[r["campaign_id"]].add(r["split"])
    assert all(len(s) == 1 for s in campaigns.values()), "fuite : campagne présente dans deux partitions"
    assert len(reports) == len({r["report_id"] for r in reports}) == 80
    print("catégories :", dict(Counter(r["category"] for r in reports)))
    print("partitions :", dict(Counter(r["split"] for r in reports)))
    print("IOC :", sum(map(len, iocs.values())), "| relations :", dict(Counter(r[2] for r in relations)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
