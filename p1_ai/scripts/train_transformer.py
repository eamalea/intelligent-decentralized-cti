"""Fine-tune SecureBERT on the training split and evaluate on the shared partitions.

    python scripts/train_transformer.py [--epochs 4] [--threads 10]

Requires models/pretrained/SecureBERT (tokenizer + pytorch_model.bin), see README.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.classification.adapters import LongDocumentAdapter  # noqa: E402
from cti_ai.classification.base import load_split, model_size_bytes  # noqa: E402
from cti_ai.classification.transformer import TransformerClassifier, TransformerConfig  # noqa: E402
from cti_ai.config import get_settings  # noqa: E402
from cti_ai.evaluation.classification_eval import evaluate_classifier, rss_mb  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--threads", type=int, default=10)
    ap.add_argument("--seed", type=int, default=13)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--warmup-ratio", type=float, default=0.06)
    ap.add_argument("--patience", type=int, default=3,
                    help="epochs without val improvement before stopping (RoBERTa can plateau for an epoch)")
    args = ap.parse_args()
    s = get_settings()
    base = s.models_dir / "pretrained/SecureBERT"
    if not (base / "pytorch_model.bin").exists() and not (base / "model.safetensors").exists():
        print("SecureBERT weights missing: run scripts/download_attack.py --securebert")
        return 1
    if (base / "pytorch_model.bin").exists():
        import hashlib

        sys.path.insert(0, str(ROOT / "scripts"))
        from download_attack import SECUREBERT_WEIGHTS_SHA256

        if hashlib.sha256((base / "pytorch_model.bin").read_bytes()).hexdigest() != SECUREBERT_WEIGHTS_SHA256:
            print("SecureBERT weights incomplete or corrupted (SHA-256 mismatch): re-run scripts/download_attack.py --securebert")
            return 1
    Xtr, ytr, _, _ = load_split(s.data_dir / "splits/train.jsonl")
    Xva, yva, _, _ = load_split(s.data_dir / "splits/val.jsonl")
    cfg = TransformerConfig(base_model_dir="pretrained/SecureBERT", epochs=args.epochs, threads=args.threads, seed=args.seed,
                            lr=args.lr, warmup_ratio=args.warmup_ratio, patience=args.patience)
    name = f"securebert_s{args.seed}"
    clf = TransformerClassifier(name, cfg)
    m0 = rss_mb()
    ckpt = s.models_dir / "transformer" / f"{name}.checkpoint.pt"  # resume point if the run is interrupted
    hist = clf.fit(Xtr, ytr, Xva, yva, log=lambda m: print(m, flush=True), checkpoint_path=ckpt)
    path = clf.save(s.models_dir / "transformer")
    ckpt.unlink(missing_ok=True)
    out_dir = s.reports_dir / "transformer" / name
    out_dir.mkdir(parents=True, exist_ok=True)
    h = asdict(hist)
    try:
        sys.path.insert(0, str(ROOT / "scripts"))
        from train_dl import plot_curves

        plot_curves(h, out_dir / "training_curves.png", name)
    except Exception as exc:  # plotting is non-essential
        print("plot failed:", exc)
    evaluated = LongDocumentAdapter(clf)
    evaluated.name = name
    res = evaluate_classifier(evaluated, out_dir, extra_meta={
        "family": "transformer", "config": asdict(cfg), "history": h, "train_time_s_total": hist.train_time_s,
        "n_parameters": sum(p.numel() for p in clf.model.parameters()), "model_size_bytes": model_size_bytes(path),
        "rss_delta_mb_training": rss_mb() - m0,
    })
    print(json.dumps({k: {m: res[k][m] for m in ("accuracy", "macro_f1", "weighted_f1")}
                      for k in ("val", "test", "cisa_dev", "cisa_test")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
