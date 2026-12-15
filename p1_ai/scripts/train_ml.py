"""Train & evaluate the classical ML classifiers (baseline first).

    python scripts/train_ml.py                      # all models
    python scripts/train_ml.py --models logreg      # baseline only

Training uses data/splits/train.jsonl ONLY (hyper-parameters via group CV
inside train). val is used for model selection and abstention thresholds;
test and the CISA external set are reported, never used for decisions.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.classification.adapters import LongDocumentAdapter  # noqa: E402
from cti_ai.classification.base import load_split, model_size_bytes  # noqa: E402
from cti_ai.classification.ml_models import model_specs, train_sklearn_model  # noqa: E402
from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.classification_eval import evaluate_classifier, rss_mb  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", nargs="*", default=list(model_specs().keys()))
    ap.add_argument("--n-jobs", type=int, default=4)
    args = ap.parse_args()
    s = get_settings()
    texts, y, groups, _ = load_split(s.data_dir / "splits/train.jsonl")
    summary = {}
    for name in args.models:
        print(f"=== {name}", flush=True)
        m0 = rss_mb()
        t0 = time.perf_counter()
        clf, cv_info = train_sklearn_model(name, texts, y, groups, n_jobs=args.n_jobs)
        train_s = time.perf_counter() - t0
        path = clf.save(s.models_dir / "ml")
        evaluated = LongDocumentAdapter(clf)  # long reports are chunked (decided on cisa_dev)
        evaluated.name = name
        res = evaluate_classifier(evaluated, s.reports_dir / "ml" / name, extra_meta={
            "family": "classical_ml", "train_time_s_total": train_s, "model_size_bytes": model_size_bytes(path),
            "rss_delta_mb_training": rss_mb() - m0, "cv": cv_info,
        })
        summary[name] = {k: {m: res[k][m] for m in ("accuracy", "macro_f1", "weighted_f1", "ece")}
                         for k in ("val", "test", "cisa_dev", "cisa_test")}
        summary[name]["best_cv_macro_f1"] = cv_info["best_cv_macro_f1"]
        print(json.dumps(summary[name], indent=1), flush=True)
    out = s.reports_dir / "ml" / "summary.json"
    prev = json.loads(out.read_text("utf-8")) if out.exists() else {}
    prev.update(summary)
    out.write_text(json.dumps(prev, indent=2), "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
