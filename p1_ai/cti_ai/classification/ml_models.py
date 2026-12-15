"""Classical ML text classifiers (TF-IDF + linear / tree models).

Design choices
--------------
* The *same* ``clean_for_classification`` preprocessing is embedded in the
  sklearn pipeline, so a serialized model cannot be used with a different
  preprocessing at inference time.
* Features: word 1-2-gram TF-IDF + character 3-5-gram TF-IDF (robust to
  morphology, tool names and the short, technical vocabulary of CTI).
* Hyper-parameters are tuned with *group-aware* cross-validation
  (StratifiedGroupKFold on the report groups of the training split only).
* Probabilities are calibrated (sigmoid / Platt) with the same group folds.
"""
from __future__ import annotations

import json
import platform
import time
from dataclasses import dataclass, field
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GridSearchCV, StratifiedGroupKFold
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

from ..labels import CATEGORIES
from ..preprocessing.text_cleaning import clean_for_classification
from ..security import record_model_hash, verify_model_file


def _clean_all(texts):
    return [clean_for_classification(t) for t in texts]


def build_features(max_word: int = 60000, max_char: int = 60000) -> FeatureUnion:
    return FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=clean_for_classification, ngram_range=(1, 2), min_df=2,
                                 max_df=0.9, sublinear_tf=True, max_features=max_word,
                                 token_pattern=r"(?u)\b[a-z][a-z0-9_\-]+\b")),
        ("char", TfidfVectorizer(preprocessor=clean_for_classification, analyzer="char_wb", ngram_range=(3, 5),
                                 min_df=3, sublinear_tf=True, max_features=max_char)),
    ])


def model_specs(seed: int = 13) -> dict[str, tuple[object, dict]]:
    """Estimator + (small, justified) hyper-parameter grid per model family."""
    specs = {
        "logreg": (LogisticRegression(max_iter=4000, class_weight="balanced", random_state=seed),
                   {"clf__C": [1.0, 4.0, 16.0, 64.0]}),
        "linear_svm": (LinearSVC(class_weight="balanced", random_state=seed),
                       {"clf__C": [0.05, 0.2, 1.0]}),
        "random_forest": (RandomForestClassifier(n_estimators=500, class_weight="balanced_subsample", n_jobs=-1,
                                                 random_state=seed),
                          {"clf__min_samples_leaf": [1, 3], "clf__max_features": ["sqrt", 0.05]}),
    }
    try:
        from lightgbm import LGBMClassifier

        specs["lightgbm"] = (
            Pipeline([("sel", SelectKBest(chi2, k=8000)),
                      ("gbm", LGBMClassifier(n_estimators=400, learning_rate=0.05, num_leaves=31,
                                             class_weight="balanced", subsample=0.8, subsample_freq=1,
                                             colsample_bytree=0.5, random_state=seed, verbose=-1, n_jobs=-1))]),
            {"clf__gbm__num_leaves": [15, 31], "clf__gbm__min_child_samples": [10, 30]},
        )
    except ImportError:  # pragma: no cover
        pass
    return specs


def _logits(model, texts) -> np.ndarray:
    if hasattr(model, "decision_function"):
        d = np.asarray(model.decision_function(texts), dtype=float)
        return d if d.ndim == 2 else np.column_stack([-d, d])
    return np.log(np.clip(model.predict_proba(texts), 1e-6, 1.0))


def _softmax(z: np.ndarray) -> np.ndarray:
    z = z - z.max(axis=1, keepdims=True)
    e = np.exp(z)
    return e / e.sum(axis=1, keepdims=True)


def fit_temperature(logits: np.ndarray, y: np.ndarray) -> float:
    """Single-parameter temperature minimising the NLL (Guo et al., 2017)."""
    from scipy.optimize import minimize_scalar

    def nll(log_t: float) -> float:
        p = _softmax(logits / np.exp(log_t))
        return float(-np.log(np.clip(p[np.arange(len(y)), y], 1e-12, 1)).mean())

    res = minimize_scalar(nll, bounds=(-4, 4), method="bounded")
    return float(np.exp(res.x))


class TemperatureScaledModel:
    """Fitted pipeline + temperature. Temperature scaling does not change the
    arg-max, so the class-balanced decision boundary is preserved while
    probabilities become calibrated."""

    def __init__(self, pipeline, temperature: float) -> None:
        self.pipeline = pipeline
        self.temperature = temperature
        self.classes_ = pipeline.classes_

    def predict_proba(self, texts) -> np.ndarray:
        return _softmax(_logits(self.pipeline, texts) / self.temperature)


@dataclass
class SklearnTextClassifier:
    """Serializable wrapper around a fitted (calibrated) sklearn pipeline."""
    name: str
    pipeline: object
    metadata: dict = field(default_factory=dict)

    def predict_proba(self, texts: list[str]) -> np.ndarray:
        proba = self.pipeline.predict_proba(list(texts))
        classes = list(self.pipeline.classes_)
        out = np.zeros((len(texts), len(CATEGORIES)))
        for j, c in enumerate(classes):
            out[:, int(c)] = proba[:, j]
        return out

    # ---------------------------------------------------------------- persistence
    def save(self, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.name}.joblib"
        joblib.dump(self.pipeline, path, compress=3)
        digest = record_model_hash(path)
        meta = dict(self.metadata, artefact=path.name, sha256=digest)
        (directory / f"{self.name}.meta.json").write_text(json.dumps(meta, indent=2), "utf-8")
        return path

    @classmethod
    def load(cls, directory: Path, name: str) -> "SklearnTextClassifier":
        path = directory / f"{name}.joblib"
        verify_model_file(path)  # never unpickle an unregistered / modified file
        meta_path = directory / f"{name}.meta.json"
        meta = json.loads(meta_path.read_text("utf-8")) if meta_path.exists() else {}
        return cls(name, joblib.load(path), meta)


def train_sklearn_model(name: str, texts: list[str], y: np.ndarray, groups: list[str], n_splits: int = 5,
                        seed: int = 13, calibrate: bool = True, n_jobs: int = 4) -> tuple[SklearnTextClassifier, dict]:
    est, grid = model_specs(seed)[name]
    pipe = Pipeline([("features", build_features()), ("clf", est)])
    cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    folds = list(cv.split(texts, y, groups))
    t0 = time.perf_counter()
    search = GridSearchCV(pipe, grid, scoring="f1_macro", cv=folds, n_jobs=n_jobs, refit=False)
    search.fit(texts, y)
    tune_s = time.perf_counter() - t0
    best = search.best_params_
    final = clone(pipe).set_params(**best)
    t1 = time.perf_counter()
    temperature = None
    if calibrate:
        # out-of-fold logits on the training groups -> temperature
        oof = np.zeros((len(texts), len(CATEGORIES)))
        for tr, te in folds:
            m = clone(final).fit([texts[i] for i in tr], y[tr])
            oof[te] = _logits(m, [texts[i] for i in te])
        temperature = fit_temperature(oof, y)
        model = TemperatureScaledModel(clone(final).fit(texts, y), temperature)
    else:
        model = final.fit(texts, y)
    fit_s = time.perf_counter() - t1
    cv_info = {
        "cv": f"StratifiedGroupKFold(n_splits={n_splits}) on training groups",
        "grid": {k: [str(v) for v in vs] for k, vs in grid.items()},
        "best_params": {k: str(v) for k, v in best.items()},
        "best_cv_macro_f1": float(search.best_score_),
        "cv_results": [
            {"params": {k: str(v) for k, v in p.items()}, "mean_macro_f1": float(m), "std": float(s)}
            for p, m, s in zip(search.cv_results_["params"], search.cv_results_["mean_test_score"],
                               search.cv_results_["std_test_score"])
        ],
        "tuning_time_s": tune_s,
        "final_fit_time_s": fit_s,
        "calibration": (f"temperature scaling (T={temperature:.3f}) fitted on out-of-fold logits of the same "
                        f"group folds" if calibrate else "none"),
        "temperature": temperature,
    }
    meta = {
        "model_name": name, "family": "classical_ml", "categories": list(CATEGORIES),
        "features": "TF-IDF word(1-2) + char_wb(3-5)", "preprocessing": "clean_for_classification",
        "training": cv_info, "sklearn_version": sklearn.__version__, "python": platform.python_version(),
    }
    return SklearnTextClassifier(name, model, meta), cv_info
