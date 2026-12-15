"""Evaluate any TextClassifier on the standard partitions (same data for all models)."""
from __future__ import annotations

import gc
import json
import os
import time
from pathlib import Path

import numpy as np
import psutil

from ..classification.base import load_split
from ..config import get_settings
from .metrics import choose_abstention_thresholds, classification_metrics, selective_metrics


CISA_DEV_PREFIXES = ("cisa-aa20", "cisa-aa21", "cisa-aa22")


def partitions() -> dict[str, Path]:
    d = get_settings().data_dir / "splits"
    return {"val": d / "val.jsonl", "test": d / "test.jsonl",
            "cisa_dev": d / "external_test_cisa.jsonl", "cisa_test": d / "external_test_cisa.jsonl"}


def load_partition(split: str):
    """CISA advisories are split by release year: AA20-AA22 = cisa_dev (allowed
    for design decisions), AA23+ = cisa_test (reported only)."""
    texts, y, groups, rows = load_split(partitions()[split])
    if split in ("cisa_dev", "cisa_test"):
        want_dev = split == "cisa_dev"
        keep = [i for i, r in enumerate(rows) if r["report_id"].startswith(CISA_DEV_PREFIXES) == want_dev]
        texts = [texts[i] for i in keep]
        y = y[keep]
        groups = [groups[i] for i in keep]
        rows = [rows[i] for i in keep]
    return texts, y, groups, rows


def rss_mb() -> float:
    return psutil.Process(os.getpid()).memory_info().rss / 1e6


def evaluate_classifier(model, out_dir: Path | None = None, extra_meta: dict | None = None,
                        save_probas: bool = True) -> dict:
    """Run the model on val / test / CISA, choose abstention thresholds on val only."""
    results: dict = {"model": model.name, **(extra_meta or {})}
    probas: dict[str, np.ndarray] = {}
    for split in partitions():
        texts, y, _, rows = load_partition(split)
        gc.collect()
        m0 = rss_mb()
        t0 = time.perf_counter()
        proba = model.predict_proba(texts)
        dt = time.perf_counter() - t0
        probas[split] = proba
        res = classification_metrics(y, proba)
        res["inference_time_s"] = dt
        res["inference_ms_per_doc"] = 1000 * dt / max(1, len(texts))
        res["rss_delta_mb_during_inference"] = rss_mb() - m0
        results[split] = res
        if out_dir and save_probas:
            out_dir.mkdir(parents=True, exist_ok=True)
            np.save(out_dir / f"proba_{split}.npy", proba)
            (out_dir / f"ids_{split}.json").write_text(json.dumps([r["report_id"] for r in rows]), "utf-8")
    _, yv, _, _ = load_partition("val")
    thr = choose_abstention_thresholds(yv, probas["val"])
    results["abstention_thresholds_from_val"] = thr
    for split in ("test", "cisa_dev", "cisa_test"):
        _, ys, _, _ = load_partition(split)
        results[split]["selective_with_val_thresholds"] = selective_metrics(
            ys, probas[split], thr["min_confidence"], thr["min_margin"])
    if out_dir:
        (out_dir / "results.json").write_text(json.dumps(results, indent=2), "utf-8")
    return results
