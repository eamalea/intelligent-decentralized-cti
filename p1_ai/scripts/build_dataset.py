"""Build the P1 corpus, partitions and dataset card.

    python scripts/build_dataset.py

Inputs : data/raw/mitre/*-attack-20.1.json, data/raw/cisa/advisories.jsonl,
         data/annotations/{entity_label_overrides,cisa_labels}.csv
Outputs: data/processed/corpus_attack.jsonl      (all ATT&CK docs, with split)
         data/splits/{train,val,test}.jsonl     (classification partitions)
         data/splits/external_test_cisa.jsonl   (real advisories, external test)
         data/splits/ioc_synthetic.jsonl        (synthetic IOC test cases)
         data/processed/entity_labels_audit.csv (every entity label decision)
         data/processed/dataset_card.json       (statistics, leakage checks, hashes)
"""
from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.data.corpus import (  # noqa: E402
    assign_groups,
    build_attack_documents,
    build_cisa_external,
    build_definition_documents,
    group_stratified_split,
    label_all_entities,
    leakage_report,
    load_overrides,
    near_duplicate_pairs,
    synthetic_ioc_cases,
)
from cti_ai.ioc import extract_iocs  # noqa: E402
from cti_ai.mitre.knowledge_base import AttackKnowledgeBase  # noqa: E402


def write_jsonl(path: Path, rows: list[dict]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    data = ROOT / "data"
    kb = AttackKnowledgeBase.load()
    overrides = load_overrides(data / "annotations/entity_label_overrides.csv")
    labels = label_all_entities(kb, overrides)

    # audit trail of every entity label decision
    audit = data / "processed/entity_labels_audit.csv"
    audit.parent.mkdir(parents=True, exist_ok=True)
    with audit.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["attack_id", "name", "type", "category", "annotation_status", "rule", "evidence"])
        for lab in sorted(labels.values(), key=lambda x: x["attack_id"]):
            w.writerow([lab["attack_id"], lab["name"], lab["type"], lab["category"] or "",
                        lab["annotation_status"], lab["rule"], json.dumps(lab.get("evidence", {}))])

    # external test set first: its advisory IDs are used to drop ATT&CK procedure
    # examples that were *derived from the same advisories* (leakage prevention)
    cisa = build_cisa_external(data / "raw/cisa/advisories.jsonl", data / "annotations/cisa_labels.csv", kb)
    cisa_ids = {d["report_id"].split("-", 1)[1].upper() for d in cisa}

    docs, build_stats = build_attack_documents(kb, labels, excluded_citation_ids=cisa_ids)
    # exact duplicates
    seen, uniq = set(), []
    for d in docs:
        h = hashlib.sha1(" ".join(d["report_text"].lower().split()).encode()).hexdigest()
        if h not in seen:
            seen.add(h)
            uniq.append(d)
    n_exact_dups = len(docs) - len(uniq)
    docs = uniq

    near = near_duplicate_pairs([d["report_text"] for d in docs], threshold=0.8)
    group_stats = assign_groups(docs, kb, near)
    group_stratified_split(docs)
    docs += build_definition_documents(kb, labels, docs)  # training split only
    leak = leakage_report(docs)

    # silver IOC annotation (extractor output, marked as such) for ATT&CK docs
    for d in docs:
        res = extract_iocs(d["report_text"], d["report_id"], d["source"])
        d["extracted_iocs"] = [{"type": i.type, "value": i.value, "annotation": "silver_extractor"}
                               for i in res.iocs if not i.suspected_false_positive]

    hashes = {"corpus_attack.jsonl": write_jsonl(data / "processed/corpus_attack.jsonl", docs)}
    for split in ("train", "val", "test"):
        hashes[f"{split}.jsonl"] = write_jsonl(data / f"splits/{split}.jsonl", [d for d in docs if d["split"] == split])
    hashes["external_test_cisa.jsonl"] = write_jsonl(data / "splits/external_test_cisa.jsonl", cisa)
    syn = synthetic_ioc_cases()
    hashes["ioc_synthetic.jsonl"] = write_jsonl(data / "splits/ioc_synthetic.jsonl", syn)

    card = {
        "name": "P1 CTI corpus",
        "categories": ["phishing", "ransomware", "malware", "vulnerability_exploitation"],
        "attack_version": kb.version,
        "attack_sources": kb.index["sources"],
        "entity_label_status": dict(Counter(lab["annotation_status"] for lab in labels.values())),
        "entity_label_categories": dict(Counter(str(lab["category"]) for lab in labels.values())),
        "n_exact_duplicate_docs_removed": n_exact_dups,
        "n_near_duplicate_pairs_ge_0.8": len(near),
        **build_stats,
        **group_stats,
        "splits": {
            s: {"n_docs": sum(1 for d in docs if d["split"] == s),
                "n_groups": len({d["group_id"] for d in docs if d["split"] == s}),
                "categories": dict(Counter(d["threat_category"] for d in docs if d["split"] == s)),
                "annotation_status": dict(Counter(d["annotation_status"] for d in docs if d["split"] == s))}
            for s in ("train", "val", "test")
        },
        "leakage_checks": leak,
        "external_test_cisa": {
            "n_advisories": len(cisa),
            "n_with_category": sum(1 for d in cisa if d["threat_category"]),
            "categories": dict(Counter(str(d["threat_category"]) for d in cisa)),
            "n_with_gold_techniques": sum(1 for d in cisa if d["mitre_techniques"]),
            "n_with_stix_iocs": sum(1 for d in cisa if d["extracted_iocs"]),
        },
        "synthetic_ioc_cases": len(syn),
        "file_sha256": hashes,
    }
    (data / "processed/dataset_card.json").write_text(json.dumps(card, indent=2), "utf-8")
    print(json.dumps({k: v for k, v in card.items() if k not in ("attack_sources", "file_sha256")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
