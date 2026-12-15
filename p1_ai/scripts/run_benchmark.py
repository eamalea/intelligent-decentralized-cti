"""Reproducible P1 benchmark: aggregates every experiment into
reports/benchmark.json and reports/BENCHMARK.md (all numbers are measured).

    python scripts/run_benchmark.py

Prerequisites (in order): build_dataset.py, train_ml.py, train_dl.py,
train_transformer.py (optional), train_mitre.py, train_ensemble.py.
"""
from __future__ import annotations

import json
import os
import platform
import sys
import time
from pathlib import Path

import numpy as np
import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.ioc_eval import evaluate_ioc_extraction  # noqa: E402
from cti_ai.labels import CATEGORIES  # noqa: E402

S = get_settings()


def rj(p: Path):
    return json.loads(p.read_text("utf-8")) if p.exists() else None


def read_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text("utf-8").splitlines() if l.strip()]


def f(x, nd=3):
    return "—" if x is None else f"{x:.{nd}f}"


# ------------------------------------------------------------------------ IOC
def ioc_benchmark() -> dict:
    syn = read_jsonl(S.data_dir / "splits/ioc_synthetic.jsonl")
    cisa = [d for d in read_jsonl(S.data_dir / "splits/external_test_cisa.jsonl") if d["extracted_iocs"]]
    dev = [d for d in cisa if d["report_id"][:9] in ("cisa-aa20", "cisa-aa21", "cisa-aa22")]
    test = [d for d in cisa if d not in dev]
    out = {}
    for name, docs in (("synthetic", syn), ("cisa_dev", dev), ("cisa_test", test)):
        for filt in (False, True):
            t0 = time.perf_counter()
            r = evaluate_ioc_extraction(docs, filter_suspected_fp=filt, restrict_gold_to_text=name != "synthetic")
            r["seconds_per_doc"] = (time.perf_counter() - t0) / max(1, len(docs))
            r.pop("errors_sample", None)
            out[f"{name}{'_filtered' if filt else '_all_candidates'}"] = r
    return out


# ------------------------------------------------------------- classification
def classification_tables() -> dict:
    rows = {}
    for fam in ("ml", "transformer"):
        root = S.reports_dir / fam
        if not root.exists():
            continue
        for d in sorted(root.iterdir()):
            r = rj(d / "results.json")
            if r:
                rows[d.name] = {"family": fam, "results": r}
    dl = rj(S.reports_dir / "dl/summary.json") or {}
    return {"single_runs": rows, "dl_multi_seed": dl, "ensemble": rj(S.reports_dir / "ensemble/results.json")}


# ----------------------------------------------------------- end-to-end perf
def end_to_end() -> dict:
    from cti_ai.api import CTIAnalyzer

    proc = psutil.Process(os.getpid())
    m0 = proc.memory_info().rss / 1e6
    t0 = time.perf_counter()
    an = CTIAnalyzer()
    sample = (ROOT / "tests" / "conftest.py").read_text("utf-8").split('"""')[1]
    an.analyze(sample, include_explanations=False)  # warm-up / model loading
    load_s = time.perf_counter() - t0
    m1 = proc.memory_info().rss / 1e6
    cisa = read_jsonl(S.data_dir / "splits/external_test_cisa.jsonl")[:10]
    lat_short, lat_long, lat_long_expl = [], [], []
    for _ in range(5):
        t = time.perf_counter()
        an.analyze(sample, include_explanations=False)
        lat_short.append(time.perf_counter() - t)
    for d in cisa:
        t = time.perf_counter()
        an.analyze(d["report_text"], include_explanations=False)
        lat_long.append(time.perf_counter() - t)
    for d in cisa[:3]:
        t = time.perf_counter()
        an.analyze(d["report_text"], include_explanations=True)
        lat_long_expl.append(time.perf_counter() - t)
    return {
        "model_loading_s": load_s, "rss_after_loading_mb": m1, "rss_increase_loading_mb": m1 - m0,
        "short_report_chars": len(sample), "short_report_latency_s_median": float(np.median(lat_short)),
        "cisa_report_chars_median": float(np.median([len(d["report_text"]) for d in cisa])),
        "cisa_report_latency_s_median": float(np.median(lat_long)),
        "cisa_report_latency_with_explanations_s_median": float(np.median(lat_long_expl)),
        "rss_peak_mb": proc.memory_info().rss / 1e6,
    }


# ---------------------------------------------------------- faithfulness test
def explanation_faithfulness(n_docs: int = 80, seed: int = 13) -> dict:
    """Deletion test: removing the passage ranked first by sentence occlusion
    must lower the predicted-class probability more than removing a random one."""
    from cti_ai.api import CTIAnalyzer
    from cti_ai.explain.explainers import sentence_occlusion
    from cti_ai.preprocessing.text_cleaning import split_sentences

    clf = CTIAnalyzer()._load_classifier()
    docs = read_jsonl(S.data_dir / "splits/test.jsonl")
    for d in docs:  # the masked subject starts sentences in lower case, which hides sentence boundaries
        d["report_text"] = d["report_text"].replace(". the threat", ". The threat")
    docs = [d for d in docs if len(split_sentences(d["report_text"])) >= 2]
    rng = np.random.default_rng(seed)
    docs = [docs[i] for i in rng.choice(len(docs), size=min(n_docs, len(docs)), replace=False)]
    top_drop, rand_drop = [], []
    for d in docs:
        text = d["report_text"]
        p = clf.predict_proba([text])[0]
        k = int(p.argmax())
        occ = sentence_occlusion(clf, text, k, top_n=1)
        if not occ["passages"]:
            top_drop.append(0.0)
        else:
            top_drop.append(occ["passages"][0]["probability_drop_when_removed"])
        sents = split_sentences(text)
        s, e, _ = sents[int(rng.integers(len(sents)))]
        rand_drop.append(float(p[k] - clf.predict_proba([text[:s] + " " + text[e:]])[0, k]))
    return {"n_docs": len(docs), "mean_drop_top_passage": float(np.mean(top_drop)),
            "mean_drop_random_passage": float(np.mean(rand_drop)),
            "share_docs_top_gt_random": float(np.mean(np.array(top_drop) > np.array(rand_drop)))}


# --------------------------------------------------------------------- report
def write_markdown(b: dict) -> str:
    L = ["# P1 benchmark (generated by `scripts/run_benchmark.py`)", "",
         f"Generated: {b['generated_at']} — Python {b['env']['python']}, CPU only ({b['env']['cpu_count']} logical cores).",
         "All numbers below are measured by the scripts of this repository; nothing is copied from the literature.", ""]
    card = b["dataset_card"]
    L += ["## Data", "",
          "| Partition | Docs | Groups | " + " | ".join(CATEGORIES) + " |", "|---|---|---|---|---|---|---|"]
    for sp in ("train", "val", "test"):
        c = card["splits"][sp]
        L.append(f"| ATT&CK {sp} | {c['n_docs']} | {c['n_groups']} | " +
                 " | ".join(str(c["categories"].get(k, 0)) for k in CATEGORIES) + " |")
    ext = card["external_test_cisa"]["categories"]
    L.append(f"| CISA advisories (labelled) | {card['external_test_cisa']['n_with_category']} | — | " +
             " | ".join(str(ext.get(k, 0)) for k in CATEGORIES) + " |")
    L += ["", f"Leakage checks: entity/group overlap train↔test = {card['leakage_checks']['test']['entity_overlap_with_train']}"
          f"/{card['leakage_checks']['test']['group_overlap_with_train']}; test docs with TF-IDF cosine ≥ 0.8 to any train doc = "
          f"{card['leakage_checks']['test']['n_docs_cosine_ge_0.8']}.", ""]

    L += ["## A. IOC extraction", "",
          "Gold: synthetic cases (by construction) and CISA author-published STIX indicators restricted to those present "
          "in the advisory text. `cisa_dev` (AA20–AA22) was used for error analysis; `cisa_test` (AA23+) was not used "
          "for any design decision.", "",
          "| Set | Mode | P | R | F1 | Exact-match docs | n docs |", "|---|---|---|---|---|---|---|"]
    for k, r in b["ioc"].items():
        L.append(f"| {k.rsplit('_', 2)[0] if 'all' in k else k.replace('_filtered', '')} | "
                 f"{'flagged FPs removed' if 'filtered' in k else 'all candidates'} | {f(r['micro']['precision'])} | "
                 f"{f(r['micro']['recall'])} | {f(r['micro']['f1'])} | {f(r['exact_match_rate'])} | {r['n_docs']} |")
    t = b["ioc"]["cisa_test_filtered"]["per_type"]
    L += ["", "Per type, `cisa_test`, flagged FPs removed:", "", "| Type | P | R | F1 | TP | FP | FN |", "|---|---|---|---|---|---|---|"]
    for typ, r in t.items():
        L.append(f"| {typ} | {f(r['precision'])} | {f(r['recall'])} | {f(r['f1'])} | {r['tp']} | {r['fp']} | {r['fn']} |")

    L += ["", "## B. Threat classification (4 classes)", "",
          "Same partitions for every model. `val` = model selection; `test` = held-out ATT&CK groups; "
          "`cisa_dev`/`cisa_test` = real full-length advisories (out-of-distribution).", "",
          "| Model | Family | val macro-F1 | test acc | test macro-P | test macro-R | test macro-F1 | test weighted-F1 | "
          "test ECE | CISA-test macro-F1 | CISA-test acc | train (s) | infer (ms/doc) | size (MB) |",
          "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, row in b["classification"]["single_runs"].items():
        r = row["results"]
        L.append(f"| {name} | {row['family']} | {f(r['val']['macro_f1'])} | {f(r['test']['accuracy'])} | "
                 f"{f(r['test']['macro_precision'])} | {f(r['test']['macro_recall'])} | {f(r['test']['macro_f1'])} | "
                 f"{f(r['test']['weighted_f1'])} | {f(r['test']['ece'])} | {f(r['cisa_test']['macro_f1'])} | "
                 f"{f(r['cisa_test']['accuracy'])} | {f(r.get('train_time_s_total'), 0)} | "
                 f"{f(r['test']['inference_ms_per_doc'], 1)} | {f(r.get('model_size_bytes', 0) / 1e6, 1)} |")
    dl = b["classification"]["dl_multi_seed"]
    if dl:
        L += ["", "Deep learning, mean ± std over seeds (" + ", ".join(str(s) for s in next(iter(dl.values()))["seeds"]) + "):", "",
              "| Config | val macro-F1 | test macro-F1 | test acc | CISA-test macro-F1 | train (s, mean) | infer (ms/doc) |",
              "|---|---|---|---|---|---|---|"]
        for name, a in dl.items():
            L.append(f"| {name} | {f(a['val']['macro_f1']['mean'])} ± {f(a['val']['macro_f1']['std'])} | "
                     f"{f(a['test']['macro_f1']['mean'])} ± {f(a['test']['macro_f1']['std'])} | "
                     f"{f(a['test']['accuracy']['mean'])} | {f(a['cisa_test']['macro_f1']['mean'])} ± "
                     f"{f(a['cisa_test']['macro_f1']['std'])} | {f(a['train_time_s_mean'], 0)} | "
                     f"{f(a['inference_ms_per_doc_test_mean'], 1)} |")
    ens = b["classification"]["ensemble"]
    if ens:
        L += ["", "### Fusion study and selection", "",
              "Selection score = validation macro-F1 (5-fold CV inside validation for fitted fusions).", "",
              "| Candidate | Selection score | test macro-F1 | test acc | CISA-dev macro-F1 | CISA-test macro-F1 |",
              "|---|---|---|---|---|---|"]
        for c in ens["candidates"]:
            L.append(f"| {c['name']} | {f(c['selection_score_val_macro_f1'])} | {f(c['test']['macro_f1'])} | "
                     f"{f(c['test']['accuracy'])} | {f(c['cisa_dev']['macro_f1'])} | {f(c['cisa_test']['macro_f1'])} |")
        sel = ens["selected"]
        L += ["", f"**Selected:** `{sel['name']}` — {sel['selection_rationale']}.",
              f"Abstention thresholds — short reports (tuned on val): min_confidence={sel['thresholds']['min_confidence']}, "
              f"min_margin={sel['thresholds']['min_margin']}; long reports ≥ {sel['thresholds'].get('long_doc_chars')} chars "
              f"(tuned on cisa_dev): min_confidence={sel['thresholds'].get('long_min_confidence')}, "
              f"min_margin={sel['thresholds'].get('long_min_margin')}. Rule: maximise selective accuracy with ≥ 70 % coverage.",
              ""]
        L += ["| Split | Coverage | Selective accuracy | Selective macro-F1 |", "|---|---|---|---|"]
        for sp, r in ens["selected_selective_performance"].items():
            L.append(f"| {sp} | {f(r['coverage'])} | {f(r.get('selective_accuracy'))} | {f(r.get('selective_macro_f1'))} |")
        chosen = next(c for c in ens["candidates"] if c["name"] == sel["name"])
        for sp in ("test", "cisa_test"):
            L += ["", f"Confusion matrix of the selected classifier on `{sp}` (rows = true, columns = predicted; "
                  f"order {', '.join(CATEGORIES)}):", "", "```"]
            L += [" ".join(f"{v:5d}" for v in row) for row in chosen[sp]["confusion_matrix"]]
            L.append("```")

    m = b["mitre"]
    if m:
        L += ["", "## C. MITRE ATT&CK mapping", "",
              f"Sentence model: {m['sentence_model']['n_sentences']} ATT&CK procedure sentences, "
              f"{m['sentence_model']['n_classes']} techniques (held-out entities and CISA-derived procedures excluded).",
              "CISA gold = technique IDs cited by the advisory authors; *masked* = IDs and adjacent official names removed "
              "from the text.", "",
              "| Configuration | Set | n | P@1 | P@5 | R@5 | F1@5 | P@10 | R@10 | F1@10 | MRR | parent R@10 |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for cname, sets in m["evaluations"].items():
            for sname, r in sets.items():
                e = r.get("exact", {})
                L.append(f"| {cname} | {sname} | {r['n_docs']} | {f(e.get('P@1'))} | {f(e.get('P@5'))} | {f(e.get('R@5'))} | "
                         f"{f(e.get('F1@5'))} | {f(e.get('P@10'))} | {f(e.get('R@10'))} | {f(e.get('F1@10'))} | "
                         f"{f(e.get('MRR'))} | {f(r.get('parent', {}).get('R@10'))} |")
    e2e = b["end_to_end"]
    L += ["", "## D. Performance (end-to-end `CTIAnalyzer.analyze`)", "",
          f"* model loading: {f(e2e['model_loading_s'], 1)} s, RSS after loading {f(e2e['rss_after_loading_mb'], 0)} MB",
          f"* short report ({e2e['short_report_chars']} chars): median {f(e2e['short_report_latency_s_median'], 3)} s",
          f"* CISA advisory (median {f(e2e['cisa_report_chars_median'], 0)} chars): median {f(e2e['cisa_report_latency_s_median'], 2)} s"
          f" without explanations, {f(e2e['cisa_report_latency_with_explanations_s_median'], 2)} s with explanations",
          f"* peak RSS during benchmark: {f(e2e['rss_peak_mb'], 0)} MB", ""]
    fa = b["explanation_faithfulness"]
    L += ["## E. Explanation faithfulness (deletion test)", "",
          f"On {fa['n_docs']} test documents, removing the passage ranked first by sentence occlusion lowers the predicted-class "
          f"probability by {f(fa['mean_drop_top_passage'])} on average vs {f(fa['mean_drop_random_passage'])} for a random "
          f"passage (top > random in {f(fa['share_docs_top_gt_random'] * 100, 1)}% of documents).", ""]
    return "\n".join(L) + "\n"


def main() -> int:
    b = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
         "env": {"python": platform.python_version(), "platform": platform.platform(), "cpu_count": os.cpu_count()},
         "dataset_card": rj(S.data_dir / "processed/dataset_card.json")}
    print("IOC...", flush=True)
    b["ioc"] = ioc_benchmark()
    b["classification"] = classification_tables()
    b["mitre"] = rj(S.reports_dir / "mitre/results.json")
    print("end-to-end...", flush=True)
    b["end_to_end"] = end_to_end()
    print("faithfulness...", flush=True)
    b["explanation_faithfulness"] = explanation_faithfulness()
    (S.reports_dir / "benchmark.json").write_text(json.dumps(b, indent=2, default=str), "utf-8")
    (S.reports_dir / "BENCHMARK.md").write_text(write_markdown(b), "utf-8")
    print("written reports/benchmark.json and reports/BENCHMARK.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
