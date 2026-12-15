"""Train the ATT&CK sentence model and evaluate the MITRE mapper (with ablations).

    python scripts/train_mitre.py

Training sentences = ATT&CK procedure examples, EXCLUDING
  * procedures of entities whose documents are in the val/test splits, and
  * procedures that cite one of the CISA advisories used for evaluation.
Evaluation:
  * attack_val  / attack_test : ATT&CK documents (gold = MITRE's own mappings)
  * cisa_dev / cisa_test      : real advisories, gold = technique IDs cited by
    the authors; text with IDs (and adjacent technique names) masked so the
    mapper cannot simply read the answer ("implicit" setting). The unmasked
    setting is also reported.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.mitre_eval import evaluate_mapper  # noqa: E402
from cti_ai.mitre.knowledge_base import AttackKnowledgeBase  # noqa: E402
from cti_ai.mitre.mapper import MitreMapper, TechniqueSentenceModel  # noqa: E402


def read_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text("utf-8").splitlines() if l.strip()]


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-eval", action="store_true", help="only (re)train the sentence model (~1 min)")
    args = ap.parse_args()
    s = get_settings()
    kb = AttackKnowledgeBase.load()
    corpus = read_jsonl(s.data_dir / "processed/corpus_attack.jsonl")
    heldout_entities = {d["entity_stix_id"] for d in corpus if d["split"] in ("val", "test")}
    cisa = read_jsonl(s.data_dir / "splits/external_test_cisa.jsonl")
    cisa_ids = {d["report_id"].split("-", 1)[1].upper() for d in cisa}
    sents, labels, n_excl_ent, n_excl_cisa = [], [], 0, 0
    for p in kb.procedures:
        if p["source_stix_id"] in heldout_entities:
            n_excl_ent += 1
            continue
        if any(c in " ".join(p.get("citations", [])).upper() for c in cisa_ids):
            n_excl_cisa += 1
            continue
        sents.append(p["text"])
        labels.append(p["technique_id"])
    print(f"training sentences={len(sents)} excluded(heldout entities)={n_excl_ent} excluded(cites CISA)={n_excl_cisa}",
          flush=True)
    model = TechniqueSentenceModel.train(sents, labels)
    model.meta.update({"excluded_heldout_entity_procedures": n_excl_ent, "excluded_cisa_citing_procedures": n_excl_cisa,
                       "attack_version": kb.version})
    model.save(s.models_dir / "mitre")
    print(model.meta, flush=True)
    if args.skip_eval:
        return 0

    sets = {
        "attack_val": ([d for d in corpus if d["split"] == "val"], "report_text"),
        "attack_test": ([d for d in corpus if d["split"] == "test"], "report_text"),
        "cisa_dev_masked": ([d for d in cisa if d["report_id"][:9] in ("cisa-aa20", "cisa-aa21", "cisa-aa22")],
                            "report_text_masked"),
        "cisa_test_masked": ([d for d in cisa if d["report_id"][:9] not in ("cisa-aa20", "cisa-aa21", "cisa-aa22")],
                             "report_text_masked"),
        "cisa_test_unmasked": ([d for d in cisa if d["report_id"][:9] not in ("cisa-aa20", "cisa-aa21", "cisa-aa22")],
                               "report_text"),
    }
    configs = {
        "full_hybrid": ("explicit_id", "expert_rule", "technique_name", "ml_model", "description_similarity"),
        "rules_only": ("explicit_id", "expert_rule"),
        "rules+names": ("explicit_id", "expert_rule", "technique_name"),
        "ml_only": ("ml_model",),
        "description_similarity_only": ("description_similarity",),
        "hybrid_without_similarity": ("explicit_id", "expert_rule", "technique_name", "ml_model"),
    }
    results = {"sentence_model": model.meta, "evaluations": {}}
    for cname, srcs in configs.items():
        mapper = MitreMapper(kb, model, use_sources=srcs)
        results["evaluations"][cname] = {}
        for sname, (docs, field) in sets.items():
            if sname == "cisa_test_unmasked" and cname not in ("full_hybrid", "hybrid_without_similarity"):
                continue
            r = evaluate_mapper(mapper, docs, field)
            results["evaluations"][cname][sname] = r
            ex = r.get("exact", {})
            print(f"{cname:28} {sname:20} n={r['n_docs']:4} P@5={ex.get('P@5', 0):.3f} R@5={ex.get('R@5', 0):.3f} "
                  f"R@10={ex.get('R@10', 0):.3f} MRR={ex.get('MRR', 0):.3f} | parent R@10={r.get('parent', {}).get('R@10', 0):.3f}",
                  flush=True)
    out = s.reports_dir / "mitre"
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2), "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
