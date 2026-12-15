"""Explainability for the category prediction.

Faithfulness first:
* ``linear_contributions`` — for TF-IDF + linear models the logit of a class is
  exactly Σ tfidf(f)·w_c(f) + b_c, so per-n-gram contributions are the model's
  own computation (no approximation).
* ``sentence_occlusion`` — model-agnostic: each passage is removed and the drop
  of the predicted-class probability is measured. It explains *this* model's
  output by construction (perturbation), for ML, DL, transformer and ensemble.
* ``lime_explanation`` / ``shap_linear_explanation`` — optional, slower local
  surrogates/attributions for offline analysis.
* ``attention_weights`` — BiLSTM attention; reported as "where the model looked",
  explicitly NOT as a causal explanation (attention ≠ explanation, Jain &
  Wallace 2019).
"""
from __future__ import annotations

import numpy as np

from ..labels import CATEGORIES
from ..preprocessing.text_cleaning import clean_for_classification, split_sentences


def _unwrap_linear(model):
    """Return (features_union, linear_clf) when the model is a TF-IDF linear pipeline."""
    m = model
    for attr in ("model",):  # adapters
        while hasattr(m, attr) and not hasattr(m, "pipeline"):
            m = getattr(m, attr)
    pipe = getattr(m, "pipeline", None)
    pipe = getattr(pipe, "pipeline", pipe)  # TemperatureScaledModel
    if pipe is None or not hasattr(pipe, "named_steps"):
        return None
    clf = pipe.named_steps.get("clf")
    if clf is None or not hasattr(clf, "coef_"):
        return None
    return pipe.named_steps["features"], clf


def linear_contributions(model, text: str, class_index: int, top_n: int = 12) -> dict | None:
    unwrapped = _unwrap_linear(model)
    if unwrapped is None:
        return None
    feats, clf = unwrapped
    x = feats.transform([text])
    coef = clf.coef_[list(clf.classes_).index(class_index)] if clf.coef_.shape[0] > 1 else clf.coef_[0]
    contrib = x.multiply(coef).tocsr()
    names = feats.get_feature_names_out()
    idx = contrib.indices
    vals = contrib.data
    order = np.argsort(-vals)
    pos = [{"feature": names[idx[i]].split("__", 1)[-1], "group": names[idx[i]].split("__", 1)[0],
            "contribution": float(vals[i])} for i in order[:top_n] if vals[i] > 0]
    neg = [{"feature": names[idx[i]].split("__", 1)[-1], "group": names[idx[i]].split("__", 1)[0],
            "contribution": float(vals[i])} for i in np.argsort(vals)[:top_n // 2] if vals[i] < 0]
    total_word = float(sum(v for i, v in zip(idx, vals) if names[i].startswith("word__")))
    total_char = float(sum(v for i, v in zip(idx, vals) if names[i].startswith("char__")))
    return {
        "method": "exact_linear_contributions",
        "class": CATEGORIES[class_index],
        "top_supporting_features": pos,
        "top_opposing_features": neg,
        "logit_share": {"word_ngrams": total_word, "char_ngrams": total_char},
        "note": "contribution = tf-idf value x class weight (exact decomposition of the linear logit)",
    }


def sentence_occlusion(model, text: str, class_index: int, max_passages: int = 30, top_n: int = 3) -> dict:
    sents = [s for s in split_sentences(text) if len(s[2]) > 15]
    if len(sents) > max_passages:  # group sentences into passages to bound cost
        k = int(np.ceil(len(sents) / max_passages))
        sents = [(sents[i][0], sents[min(i + k, len(sents)) - 1][1],
                  text[sents[i][0]:sents[min(i + k, len(sents)) - 1][1]]) for i in range(0, len(sents), k)]
    if len(sents) < 2:
        return {"method": "sentence_occlusion", "passages": [], "note": "single passage: occlusion not informative"}
    base = float(model.predict_proba([text])[0, class_index])
    variants = [text[:s] + " " + text[e:] for s, e, _ in sents]
    probs = model.predict_proba(variants)[:, class_index]
    drops = base - probs
    order = np.argsort(-drops)
    return {
        "method": "sentence_occlusion",
        "class": CATEGORIES[class_index],
        "base_probability": base,
        "passages": [{"text": sents[i][2][:400], "char_start": int(sents[i][0]), "char_end": int(sents[i][1]),
                      "probability_drop_when_removed": float(drops[i])} for i in order[:top_n] if drops[i] > 0],
        "note": "probability drop of the predicted class when the passage is removed (model-agnostic, faithful)",
    }


def lime_explanation(model, text: str, class_index: int, num_features: int = 10, num_samples: int = 500) -> dict:
    from lime.lime_text import LimeTextExplainer

    exp = LimeTextExplainer(class_names=list(CATEGORIES), random_state=13).explain_instance(
        text, model.predict_proba, labels=[class_index], num_features=num_features, num_samples=num_samples)
    return {"method": "lime", "class": CATEGORIES[class_index], "num_samples": num_samples,
            "features": [{"token": w, "weight": float(v)} for w, v in exp.as_list(label=class_index)],
            "local_fidelity_r2": float(exp.score)}


def shap_linear_explanation(model, background_texts: list[str], text: str, class_index: int, top_n: int = 10) -> dict | None:
    unwrapped = _unwrap_linear(model)
    if unwrapped is None:
        return None
    import shap

    feats, clf = unwrapped
    Xb = feats.transform(background_texts)
    expl = shap.LinearExplainer((clf.coef_, clf.intercept_), Xb)
    sv = expl.shap_values(feats.transform([text]))
    vals = sv[class_index][0] if isinstance(sv, list) else np.asarray(sv)[0, :, class_index]
    vals = np.asarray(vals).ravel()
    names = feats.get_feature_names_out()
    order = np.argsort(-np.abs(vals))[:top_n]
    return {"method": "shap_linear", "class": CATEGORIES[class_index],
            "features": [{"feature": names[i].split("__", 1)[-1], "shap_value": float(vals[i])} for i in order]}


def attention_weights(dl_model, text: str, top_n: int = 15) -> dict | None:
    if not hasattr(dl_model, "attention"):
        return None
    att = dl_model.attention(text)
    if not att:
        return None
    top = sorted(att, key=lambda x: -x[1])[:top_n]
    return {"method": "bilstm_attention", "top_tokens": [{"token": t, "weight": w} for t, w in top],
            "note": "attention shows where the model looked; it is not a causal attribution"}


def explain_prediction(model, text: str, class_index: int, include_linear: bool = True) -> dict:
    out = {"category": CATEGORIES[class_index], "methods": []}
    if include_linear:
        lin = linear_contributions(model, text, class_index)
        if lin:
            out["methods"].append(lin)
    out["methods"].append(sentence_occlusion(model, text, class_index))
    return out


__all__ = ["linear_contributions", "sentence_occlusion", "lime_explanation", "shap_linear_explanation",
           "attention_weights", "explain_prediction", "clean_for_classification"]
