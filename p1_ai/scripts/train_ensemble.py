"""Fusion study (soft voting / weighted / stacking) and final classifier selection.

    python scripts/train_ensemble.py

Uses the probabilities saved by the training scripts (same documents, same
order for every model). Selection protocol (decided before looking at test):
  1. score every candidate on VALIDATION macro-F1; fusions that are *fitted* on
     validation (weighted, stacking) are scored by 5-fold cross-validation
     inside validation, so they are not favoured by in-sample optimism;
  2. among candidates within 0.01 of the best, prefer the simplest
     (single model < soft voting < weighted < stacking), then the fastest.
Test / CISA numbers are reported for every candidate but never used to choose.
Writes models/selected_classifier.json (+ stacking meta-model if selected).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.model_selection import StratifiedKFold

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.classification.ensemble import fit_stacking, fuse, optimise_weights  # noqa: E402
from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.classification_eval import load_partition  # noqa: E402
from cti_ai.evaluation.metrics import choose_abstention_thresholds, classification_metrics, selective_metrics  # noqa: E402
from cti_ai.security import record_model_hash  # noqa: E402

SPLITS = ("val", "test", "cisa_dev", "cisa_test")
COMPLEXITY = {"single": 0, "soft_voting": 1, "weighted": 2, "stacking": 3}


def collect_candidates(s) -> dict[str, dict]:
    cands = {}
    for fam_dir, family in (("ml", "ml"), ("dl", "dl"), ("transformer", "transformer")):
        root = s.reports_dir / fam_dir
        if not root.exists():
            continue
        for d in sorted(root.iterdir()):
            res = d / "results.json"
            if not res.exists() or not all((d / f"proba_{sp}.npy").exists() for sp in SPLITS):
                continue
            name = d.name
            # only models whose weights were kept (best seed for DL)
            kept = {"ml": s.models_dir / "ml" / f"{name}.joblib", "dl": s.models_dir / "dl" / f"{name}.pt",
                    "transformer": s.models_dir / "transformer" / name / "model.safetensors"}[family]
            if not kept.exists():
                continue
            r = json.loads(res.read_text("utf-8"))
            cands[name] = {"family": family, "probas": {sp: np.load(d / f"proba_{sp}.npy") for sp in SPLITS},
                           "ms_per_doc": r["test"]["inference_ms_per_doc"]}
    return cands


def cv_score_fitted(method: str, member_val: list[np.ndarray], y: np.ndarray, seed: int = 13) -> float:
    from sklearn.metrics import f1_score

    pred = np.zeros(len(y), dtype=int)
    for tr, te in StratifiedKFold(5, shuffle=True, random_state=seed).split(member_val[0], y):
        tr_p = [p[tr] for p in member_val]
        te_p = [p[te] for p in member_val]
        if method == "weighted":
            w, _ = optimise_weights(tr_p, y[tr])
            pred[te] = fuse(te_p, "weighted", w).argmax(1)
        else:
            meta = fit_stacking(tr_p, y[tr])
            pred[te] = fuse(te_p, "stacking", meta_model=meta).argmax(1)
    return float(f1_score(y, pred, average="macro"))


def main() -> int:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--allow-large-models", action="store_true",
                    help="also allow DL/transformer members in production (weights > 100 MB, not in Git)")
    args = ap.parse_args()
    s = get_settings()
    ys = {sp: load_partition(sp)[1] for sp in SPLITS}
    cands = collect_candidates(s)
    if not cands:
        print("no trained models with saved probabilities")
        return 1
    rows = []
    for name, c in cands.items():
        rows.append({"name": name, "method": "single", "members": [name], "val_score": None,
                     "metrics": {sp: classification_metrics(ys[sp], c["probas"][sp]) for sp in SPLITS},
                     "ms_per_doc": c["ms_per_doc"]})
        rows[-1]["val_score"] = rows[-1]["metrics"]["val"]["macro_f1"]

    # member pool: best model of each family (by val), plus the 2nd best overall if from another family
    by_family: dict[str, tuple[str, float]] = {}
    for r in rows:
        fam = cands[r["name"]]["family"]
        if fam not in by_family or r["val_score"] > by_family[fam][1]:
            by_family[fam] = (r["name"], r["val_score"])
    pools = []
    fam_best = [n for n, _ in sorted(by_family.values(), key=lambda x: -x[1])]
    if len(fam_best) >= 2:
        pools.append(fam_best)
        pools.append(fam_best[:2])
    top_ml = sorted([r for r in rows if cands[r["name"]]["family"] == "ml"], key=lambda r: -r["val_score"])[:2]
    if len(top_ml) == 2:
        pools.append([r["name"] for r in top_ml])
    seen = set()
    for pool in pools:
        key = tuple(sorted(pool))
        if key in seen:
            continue
        seen.add(key)
        mv = [cands[n]["probas"] for n in pool]
        ms = float(sum(cands[n]["ms_per_doc"] for n in pool))
        # soft voting (not fitted)
        P = {sp: fuse([m[sp] for m in mv], "soft_voting") for sp in SPLITS}
        rows.append({"name": "soft_voting(" + "+".join(pool) + ")", "method": "soft_voting", "members": pool,
                     "metrics": {sp: classification_metrics(ys[sp], P[sp]) for sp in SPLITS}, "ms_per_doc": ms})
        rows[-1]["val_score"] = rows[-1]["metrics"]["val"]["macro_f1"]
        # weighted (weights fitted on full val; scored by CV inside val)
        w, _ = optimise_weights([m["val"] for m in mv], ys["val"])
        P = {sp: fuse([m[sp] for m in mv], "weighted", w) for sp in SPLITS}
        rows.append({"name": "weighted(" + "+".join(pool) + ")", "method": "weighted", "members": pool,
                     "weights": w.tolist(), "metrics": {sp: classification_metrics(ys[sp], P[sp]) for sp in SPLITS},
                     "ms_per_doc": ms, "val_score": cv_score_fitted("weighted", [m["val"] for m in mv], ys["val"])})
        # stacking
        meta = fit_stacking([m["val"] for m in mv], ys["val"])
        P = {sp: fuse([m[sp] for m in mv], "stacking", meta_model=meta) for sp in SPLITS}
        rows.append({"name": "stacking(" + "+".join(pool) + ")", "method": "stacking", "members": pool,
                     "metrics": {sp: classification_metrics(ys[sp], P[sp]) for sp in SPLITS}, "ms_per_doc": ms,
                     "val_score": cv_score_fitted("stacking", [m["val"] for m in mv], ys["val"]), "_meta": meta})

    best_overall = max(rows, key=lambda r: r["val_score"])
    # deployment constraint: the production model must work after a plain `git clone`
    eligible = rows if args.allow_large_models else \
        [r for r in rows if all(cands[n]["family"] == "ml" for n in r["members"])]
    best = max(r["val_score"] for r in eligible)
    near = [r for r in eligible if r["val_score"] >= best - 0.01]
    chosen = sorted(near, key=lambda r: (COMPLEXITY[r["method"]], r["ms_per_doc"]))[0]

    # abstention thresholds: short reports from validation, long (window-averaged)
    # reports from cisa_dev — both are tuning sets, never test
    mv = [cands[n]["probas"] for n in chosen["members"]]

    def chosen_probas(sp: str) -> np.ndarray:
        if chosen["method"] == "single":
            return mv[0][sp]
        if chosen["method"] == "stacking":
            return fuse([m[sp] for m in mv], "stacking", meta_model=chosen["_meta"])
        return fuse([m[sp] for m in mv], chosen["method"], np.array(chosen.get("weights") or [1] * len(mv)))

    thr = choose_abstention_thresholds(ys["val"], chosen_probas("val"))
    thr_long = choose_abstention_thresholds(ys["cisa_dev"], chosen_probas("cisa_dev"))

    sel = {
        "name": chosen["name"],
        "method": "soft_voting" if chosen["method"] == "single" else chosen["method"],
        "members": [{"family": cands[n]["family"], "name": n} for n in chosen["members"]],
        "weights": chosen.get("weights"),
        "thresholds": {"min_confidence": thr["min_confidence"], "min_margin": thr["min_margin"],
                       "long_min_confidence": thr_long["min_confidence"], "long_min_margin": thr_long["min_margin"],
                       "long_doc_chars": 2500},
        "threshold_selection": {"short_reports_from_val": thr, "long_reports_from_cisa_dev": thr_long},
        "selection_rationale": (f"highest validation macro-F1 ({chosen['val_score']:.4f}; fitted fusions scored by "
                                f"5-fold CV within validation); simplest/fastest among candidates within 0.01 of the "
                                f"best ({best:.4f})" +
                                ("" if args.allow_large_models else
                                 f"; restricted to models small enough to be versioned in Git (best overall: "
                                 f"{best_overall['name']}, {best_overall['val_score']:.4f})")),
    }
    if chosen["method"] == "stacking":
        path = s.models_dir / "ensemble" / "stacking_meta.joblib"
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(chosen["_meta"], path)
        record_model_hash(path)
        sel["meta_model"] = "ensemble/stacking_meta.joblib"
    (s.models_dir / "selected_classifier.json").write_text(json.dumps(sel, indent=2), "utf-8")

    table = []
    for r in sorted(rows, key=lambda r: -r["val_score"]):
        entry = {"name": r["name"], "method": r["method"], "members": r["members"], "weights": r.get("weights"),
                 "selection_score_val_macro_f1": r["val_score"], "ms_per_doc": r["ms_per_doc"]}
        for sp in SPLITS:
            m = r["metrics"][sp]
            entry[sp] = {k: m[k] for k in ("accuracy", "macro_precision", "macro_recall", "macro_f1", "weighted_f1",
                                           "ece", "brier", "confusion_matrix")}
        table.append(entry)
    # selective (abstention) performance of the chosen config
    sel_perf = {}
    for sp in ("test", "cisa_dev", "cisa_test"):
        t = thr_long if sp.startswith("cisa") else thr  # all CISA advisories are long reports
        sel_perf[sp] = selective_metrics(ys[sp], chosen_probas(sp), t["min_confidence"], t["min_margin"])
    out = s.reports_dir / "ensemble"
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.json").write_text(json.dumps({"candidates": table, "selected": sel,
                                                  "selected_selective_performance": sel_perf}, indent=2), "utf-8")
    for e in table:
        print(f"{e['name'][:70]:70} valsel={e['selection_score_val_macro_f1']:.3f} test={e['test']['macro_f1']:.3f} "
              f"cisa_dev={e['cisa_dev']['macro_f1']:.3f} cisa_test={e['cisa_test']['macro_f1']:.3f}")
    print("SELECTED:", json.dumps(sel, indent=1))
    print("selective:", sel_perf)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
