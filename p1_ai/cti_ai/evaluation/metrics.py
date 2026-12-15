"""Classification metrics shared by every model (ML, DL, transformer, ensemble)."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_recall_fscore_support,
)

from ..labels import CATEGORIES


def expected_calibration_error(y_true: np.ndarray, proba: np.ndarray, n_bins: int = 10) -> float:
    conf = proba.max(axis=1)
    pred = proba.argmax(axis=1)
    correct = (pred == y_true).astype(float)
    bins = np.linspace(0, 1, n_bins + 1)
    ece = 0.0
    for lo, hi in zip(bins[:-1], bins[1:]):
        m = (conf > lo) & (conf <= hi)
        if m.any():
            ece += m.mean() * abs(correct[m].mean() - conf[m].mean())
    return float(ece)


def multiclass_brier(y_true: np.ndarray, proba: np.ndarray) -> float:
    onehot = np.eye(proba.shape[1])[y_true]
    return float(((proba - onehot) ** 2).sum(axis=1).mean())


def classification_metrics(y_true, proba: np.ndarray, labels=CATEGORIES) -> dict:
    y_true = np.asarray(y_true)
    pred = proba.argmax(axis=1)
    k = list(range(len(labels)))
    p, r, f, s = precision_recall_fscore_support(y_true, pred, labels=k, zero_division=0)
    out = {
        "n": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, pred)),
        "macro_precision": float(p.mean()),
        "macro_recall": float(r.mean()),
        "macro_f1": float(f1_score(y_true, pred, labels=k, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, pred, labels=k, average="weighted", zero_division=0)),
        "per_class": {labels[i]: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                                  "support": int(s[i])} for i in k},
        "confusion_matrix": confusion_matrix(y_true, pred, labels=k).tolist(),
        "confusion_matrix_labels": list(labels),
        "ece": expected_calibration_error(y_true, proba),
        "brier": multiclass_brier(y_true, proba),
    }
    try:
        out["log_loss"] = float(log_loss(y_true, np.clip(proba, 1e-9, 1), labels=k))
    except ValueError:
        out["log_loss"] = None
    return out


def selective_metrics(y_true, proba: np.ndarray, min_conf: float, min_margin: float) -> dict:
    """Accuracy/F1 on the predictions the system accepts (others -> 'uncertain')."""
    y_true = np.asarray(y_true)
    srt = np.sort(proba, axis=1)
    conf, margin = srt[:, -1], srt[:, -1] - srt[:, -2]
    keep = (conf >= min_conf) & (margin >= min_margin)
    pred = proba.argmax(axis=1)
    res = {"min_confidence": min_conf, "min_margin": min_margin, "coverage": float(keep.mean())}
    if keep.any():
        res["selective_accuracy"] = float((pred[keep] == y_true[keep]).mean())
        res["selective_macro_f1"] = float(f1_score(y_true[keep], pred[keep], labels=list(range(proba.shape[1])),
                                                   average="macro", zero_division=0))
    return res


def choose_abstention_thresholds(y_true, proba: np.ndarray, min_coverage: float = 0.70) -> dict:
    """Pick (min_conf, min_margin) on held-out *tuning* data (validation, or
    cisa_dev for long reports): maximise selective accuracy subject to keeping
    at least ``min_coverage`` of the reports (i.e. abstain on at most 30%);
    ties -> larger coverage."""
    best = None
    for c in np.arange(0.25, 0.96, 0.025):
        for m in (0.0, 0.025, 0.05, 0.075, 0.10, 0.15, 0.20, 0.30):
            s = selective_metrics(y_true, proba, float(round(c, 3)), m)
            if s["coverage"] < min_coverage:
                continue
            key = (round(s["selective_accuracy"], 6), s["coverage"])
            if best is None or key > (round(best["selective_accuracy"], 6), best["coverage"]):
                best = s
    chosen = dict(best or selective_metrics(y_true, proba, 0.0, 0.0))
    chosen["rule"] = f"max selective accuracy s.t. coverage >= {min_coverage}"
    chosen["base_accuracy_no_abstention"] = float((np.asarray(proba).argmax(1) == np.asarray(y_true)).mean())
    return chosen
