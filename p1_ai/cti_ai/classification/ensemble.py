"""Fusion of ML / DL / transformer predictions.

Methods
-------
* ``soft_voting``   mean of the members' calibrated probabilities;
* ``weighted``      convex combination, weights chosen on the *validation* split
                    (grid over the simplex, objective = macro-F1, tie-break = NLL);
* ``stacking``      multinomial logistic regression on the members' log-probas,
                    fitted on validation predictions (members never saw val
                    labels during training except DL/transformer early stopping;
                    this is reported as a limitation).

Every prediction returns per-member probabilities, the member votes, a
disagreement flag, the entropy and an ``uncertain`` decision when the fused
confidence or the margin is below the thresholds chosen on validation.
"""
from __future__ import annotations

import itertools
import json
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, log_loss

from ..labels import CATEGORIES, UNCERTAIN


def _entropy(p: np.ndarray) -> np.ndarray:
    return -(np.clip(p, 1e-12, 1) * np.log(np.clip(p, 1e-12, 1))).sum(axis=1) / np.log(p.shape[1])


def fuse(member_probas: list[np.ndarray], method: str, weights: np.ndarray | None = None,
         meta_model: LogisticRegression | None = None) -> np.ndarray:
    P = np.stack(member_probas)  # (M, n, K)
    if method == "soft_voting":
        return P.mean(axis=0)
    if method == "weighted":
        w = np.asarray(weights, dtype=float)
        return np.tensordot(w / w.sum(), P, axes=1)
    if method == "stacking":
        X = np.concatenate([np.log(np.clip(p, 1e-6, 1)) for p in member_probas], axis=1)
        return meta_model.predict_proba(X)
    raise ValueError(method)


def optimise_weights(member_probas: list[np.ndarray], y: np.ndarray, step: float = 0.1) -> tuple[np.ndarray, float]:
    M = len(member_probas)
    grid = np.round(np.arange(0, 1 + 1e-9, step), 3)
    best, best_key = None, None
    for w in itertools.product(grid, repeat=M):
        if abs(sum(w) - 1) > 1e-6:
            continue
        p = fuse(member_probas, "weighted", np.array(w))
        key = (f1_score(y, p.argmax(1), average="macro"), -log_loss(y, np.clip(p, 1e-9, 1), labels=range(p.shape[1])))
        if best_key is None or key > best_key:
            best, best_key = np.array(w), key
    return best, best_key[0]


def fit_stacking(member_probas: list[np.ndarray], y: np.ndarray, seed: int = 13) -> LogisticRegression:
    X = np.concatenate([np.log(np.clip(p, 1e-6, 1)) for p in member_probas], axis=1)
    return LogisticRegression(C=1.0, max_iter=2000, class_weight="balanced", random_state=seed).fit(X, y)


@dataclass
class EnsembleClassifier:
    members: list  # TextClassifier instances (already wrapped for long documents)
    method: str = "soft_voting"
    weights: list[float] | None = None
    meta_model: object = None
    min_confidence: float = 0.45
    min_margin: float = 0.10
    name: str = "ensemble"
    info: dict = field(default_factory=dict)
    # long reports are classified by window averaging -> flatter probabilities;
    # they get their own thresholds (tuned on cisa_dev)
    long_doc_chars: int = 2500
    long_min_confidence: float | None = None
    long_min_margin: float | None = None

    def thresholds_for(self, text: str) -> tuple[float, float, str]:
        if len(text) >= self.long_doc_chars and self.long_min_confidence is not None:
            return self.long_min_confidence, self.long_min_margin or 0.0, "long_report"
        return self.min_confidence, self.min_margin, "short_report"

    def member_probas(self, texts: list[str]) -> list[np.ndarray]:
        return [m.predict_proba(texts) for m in self.members]

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        return fuse(self.member_probas(texts), self.method,
                    np.array(self.weights) if self.weights else None, self.meta_model)

    def predict_details(self, texts: list[str]) -> list[dict]:
        mp = self.member_probas(texts)
        fused = fuse(mp, self.method, np.array(self.weights) if self.weights else None, self.meta_model)
        ent = _entropy(fused)
        out = []
        for i in range(len(texts)):
            p = fused[i]
            order = np.argsort(-p)
            conf, margin = float(p[order[0]]), float(p[order[0]] - p[order[1]])
            votes = {m.name: CATEGORIES[int(mp[j][i].argmax())] for j, m in enumerate(self.members)}
            disagreement = len(set(votes.values())) > 1
            min_conf, min_margin, regime = self.thresholds_for(texts[i])
            uncertain = conf < min_conf or margin < min_margin
            reasons = []
            if conf < min_conf:
                reasons.append(f"top probability {conf:.2f} < {min_conf:.3f} ({regime} threshold)")
            if margin < min_margin:
                reasons.append(f"margin {margin:.2f} < {min_margin:.3f} ({regime} threshold)")
            out.append({
                "predicted_category": UNCERTAIN if uncertain else CATEGORIES[order[0]],
                "top_category": CATEGORIES[order[0]],
                "category_probabilities": {c: float(p[k]) for k, c in enumerate(CATEGORIES)},
                "classification_confidence": conf,
                "margin": margin,
                "normalized_entropy": float(ent[i]),
                "uncertain": bool(uncertain),
                "uncertainty_reasons": reasons,
                "member_predictions": {m.name: {"category": votes[m.name],
                                                "probabilities": {c: float(mp[j][i][k]) for k, c in enumerate(CATEGORIES)}}
                                       for j, m in enumerate(self.members)},
                "members_disagree": disagreement,
                "member_std_of_top_class": float(np.std([mp[j][i][order[0]] for j in range(len(self.members))])),
                "fusion_method": self.method,
            })
        return out


def save_ensemble_spec(path: Path, spec: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(spec, indent=2), "utf-8")
