"""Train & evaluate the deep-learning classifiers on the same partitions as ML.

    python scripts/train_dl.py                                   # default grid, seeds 13 21 42
    python scripts/train_dl.py --archs textcnn --inits random --seeds 13

For every (architecture, embedding init) the script trains one model per seed,
evaluates each (val/test/cisa_dev/cisa_test) and reports mean ± std. The model
with the best *validation* macro-F1 among seeds is kept as the serialized
artefact of that configuration.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from cti_ai.classification.adapters import LongDocumentAdapter  # noqa: E402
from cti_ai.classification.base import load_split, model_size_bytes  # noqa: E402
from cti_ai.classification.dl_models import DLConfig, TorchTextClassifier, n_params  # noqa: E402
from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.classification_eval import evaluate_classifier, rss_mb  # noqa: E402


def securebert_weights_ok(d: Path) -> bool:
    import hashlib

    from download_attack import SECUREBERT_WEIGHTS_SHA256

    p = d / "pytorch_model.bin"
    return p.exists() and hashlib.sha256(p.read_bytes()).hexdigest() == SECUREBERT_WEIGHTS_SHA256


def plot_curves(history: dict, path: Path, title: str) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ep = [e["epoch"] for e in history["epochs"]]
    fig, ax = plt.subplots(1, 2, figsize=(9, 3.2))
    ax[0].plot(ep, [e["train_loss"] for e in history["epochs"]], label="train loss")
    ax[0].plot(ep, [e["val_loss"] for e in history["epochs"]], label="val loss")
    ax[0].set_xlabel("epoch")
    ax[0].legend()
    ax[1].plot(ep, [e["train_accuracy"] for e in history["epochs"]], label="train acc")
    ax[1].plot(ep, [e["val_accuracy"] for e in history["epochs"]], label="val acc")
    ax[1].plot(ep, [e["val_macro_f1"] for e in history["epochs"]], label="val macro-F1")
    ax[1].axvline(history["best_epoch"], ls="--", c="grey", lw=0.8)
    ax[1].set_xlabel("epoch")
    ax[1].legend()
    fig.suptitle(title)
    fig.tight_layout()
    fig.savefig(path, dpi=110)
    plt.close(fig)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--archs", nargs="*", default=["bilstm_attention", "textcnn"])
    ap.add_argument("--inits", nargs="*", default=["random", "securebert"])
    ap.add_argument("--seeds", nargs="*", type=int, default=[13, 21, 42])
    ap.add_argument("--threads", type=int, default=8)
    args = ap.parse_args()
    torch.set_num_threads(args.threads)
    s = get_settings()
    tok_dir = str(s.models_dir / "pretrained/SecureBERT")
    Xtr, ytr, _, _ = load_split(s.data_dir / "splits/train.jsonl")
    Xva, yva, _, _ = load_split(s.data_dir / "splits/val.jsonl")
    summary_path = s.reports_dir / "dl" / "summary.json"
    summary = json.loads(summary_path.read_text("utf-8")) if summary_path.exists() else {}
    for arch in args.archs:
        for init in args.inits:
            if init == "securebert" and not securebert_weights_ok(Path(tok_dir)):
                print(f"skip {arch}/{init}: SecureBERT weights missing or incomplete "
                      f"(run scripts/download_attack.py --securebert)", flush=True)
                continue
            cfg_name = f"{arch}_{init}"
            runs, best = [], None
            for seed in args.seeds:
                name = f"{cfg_name}_s{seed}"
                cfg = DLConfig(arch=arch, embedding_init=init, seed=seed, tokenizer_dir="pretrained/SecureBERT")
                clf = TorchTextClassifier(name, cfg)
                m0 = rss_mb()
                hist = clf.fit(Xtr, ytr, Xva, yva, log=lambda m: print(m, flush=True))
                out_dir = s.reports_dir / "dl" / name
                out_dir.mkdir(parents=True, exist_ok=True)
                path = clf.save(s.models_dir / "dl")
                from dataclasses import asdict

                h = asdict(hist)
                plot_curves(h, out_dir / "training_curves.png", name)
                evaluated = LongDocumentAdapter(clf)
                evaluated.name = name
                res = evaluate_classifier(evaluated, out_dir, extra_meta={
                    "family": "deep_learning", "config": json.loads((s.models_dir / "dl" / f"{name}.meta.json")
                                                                     .read_text("utf-8"))["config"],
                    "history": h, "train_time_s_total": hist.train_time_s, "n_parameters": n_params(clf.model),
                    "model_size_bytes": model_size_bytes(path), "rss_delta_mb_training": rss_mb() - m0,
                })
                runs.append(res)
                if best is None or res["val"]["macro_f1"] > best[1]:
                    best = (name, res["val"]["macro_f1"])
            agg = {}
            for split in ("val", "test", "cisa_dev", "cisa_test"):
                agg[split] = {}
                for m in ("accuracy", "macro_f1", "weighted_f1", "ece"):
                    vals = [r[split][m] for r in runs]
                    agg[split][m] = {"mean": float(np.mean(vals)), "std": float(np.std(vals)), "runs": vals}
            agg["train_time_s_mean"] = float(np.mean([r["train_time_s_total"] for r in runs]))
            agg["inference_ms_per_doc_test_mean"] = float(np.mean([r["test"]["inference_ms_per_doc"] for r in runs]))
            agg["best_seed_model"] = best[0]
            agg["seeds"] = args.seeds
            # keep only the best-validation seed's weights (reports of all seeds are kept)
            from cti_ai.security import unregister_model

            for seed in args.seeds:
                nm = f"{cfg_name}_s{seed}"
                if nm != best[0]:
                    unregister_model(s.models_dir / "dl" / f"{nm}.pt")
            summary[cfg_name] = agg
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            summary_path.write_text(json.dumps(summary, indent=2), "utf-8")
            print(cfg_name, json.dumps({k: {m: round(v[m]["mean"], 4) for m in ("macro_f1", "accuracy")}
                                        for k, v in agg.items() if isinstance(v, dict) and "macro_f1" in v}),
                  flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
