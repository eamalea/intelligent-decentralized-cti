import json

import numpy as np
import pytest

from cti_ai.classification.adapters import LongDocumentAdapter, PriorCorrected, chunk_text, select_threat_content
from cti_ai.classification.ensemble import EnsembleClassifier, fuse, optimise_weights
from cti_ai.evaluation.metrics import choose_abstention_thresholds, classification_metrics, expected_calibration_error
from cti_ai.labels import CATEGORIES


class Const:
    def __init__(self, p, name="c"):
        self.p = np.asarray(p, float)
        self.name = name

    def predict_proba(self, texts):
        return np.tile(self.p, (len(texts), 1))


def test_categories_are_four_and_explicit():
    assert CATEGORIES == ("phishing", "ransomware", "malware", "vulnerability_exploitation")


def test_metrics_shapes_and_values():
    y = np.array([0, 1, 2, 3])
    r = classification_metrics(y, np.eye(4))
    assert r["accuracy"] == 1 and r["macro_f1"] == 1 and len(r["confusion_matrix"]) == 4
    assert expected_calibration_error(y, np.eye(4)) == 0.0


def test_abstention_thresholds_chosen():
    rng = np.random.default_rng(0)
    p = rng.dirichlet(np.ones(4), size=200)
    y = p.argmax(1)
    y[:50] = (y[:50] + 1) % 4
    thr = choose_abstention_thresholds(y, p)
    assert 0 < thr["coverage"] <= 1 and "min_confidence" in thr


def test_fusion_methods():
    a, b = np.array([[0.7, 0.1, 0.1, 0.1]]), np.array([[0.1, 0.7, 0.1, 0.1]])
    assert np.allclose(fuse([a, b], "soft_voting"), [[0.4, 0.4, 0.1, 0.1]])
    assert np.allclose(fuse([a, b], "weighted", np.array([3, 1])), [[0.55, 0.25, 0.1, 0.1]])
    w, f1 = optimise_weights([np.tile(a, (4, 1)), np.tile(b, (4, 1))], np.array([0, 0, 0, 0]))
    assert w[0] > w[1]


def test_ensemble_details_uncertain_and_disagreement():
    ens = EnsembleClassifier([Const([0.4, 0.35, 0.15, 0.1], "m1"), Const([0.3, 0.4, 0.2, 0.1], "m2")],
                             min_confidence=0.45, min_margin=0.1)
    d = ens.predict_details(["x"])[0]
    assert d["predicted_category"] == "uncertain" and d["uncertain"] and d["members_disagree"]
    assert abs(sum(d["category_probabilities"].values()) - 1) < 1e-9
    confident = EnsembleClassifier([Const([0.9, 0.05, 0.03, 0.02])]).predict_details(["x"])[0]
    assert confident["predicted_category"] == "phishing" and not confident["uncertain"]


def test_adapters():
    long_text = ("The actor encrypted files. " * 200) + "\nMitigations\nPatch systems. " * 50
    body = select_threat_content(long_text)
    assert "Patch systems" not in body
    chunks = chunk_text(body, target_chars=300, max_chunks=5)
    assert 1 <= len(chunks) <= 5
    m = LongDocumentAdapter(Const([0.25, 0.25, 0.25, 0.25]))
    assert m.predict_proba(["short", long_text]).shape == (2, 4)
    pc = PriorCorrected(Const([0.5, 0.5, 0.0, 0.0]), np.array([0.8, 0.2, 0.5, 0.5]))
    assert pc.predict_proba(["x"])[0].argmax() == 1


SAMPLES = {
    "ransomware": "The malware encrypts files on the victim system and drops a ransom note demanding bitcoin.",
    "phishing": "The actor sent spearphishing emails with malicious attachments to employees.",
}


@pytest.mark.parametrize("family,name", [("ml", "logreg"), ("ml", "linear_svm")])
def test_serialized_ml_models_load_and_predict(settings, family, name):
    if not (settings.models_dir / "ml" / f"{name}.joblib").exists():
        pytest.skip("model not trained")
    from cti_ai.classification.registry import load_classifier

    m = load_classifier(family, name)
    p = m.predict_proba(list(SAMPLES.values()))
    assert p.shape == (2, 4) and np.allclose(p.sum(1), 1)
    meta = json.loads((settings.models_dir / "ml" / f"{name}.meta.json").read_text("utf-8"))
    assert meta["categories"] == list(CATEGORIES) and meta["sha256"]


def test_selected_classifier_loads(settings, models_available):
    if not models_available:
        pytest.skip("no selected classifier")
    from cti_ai.api import CTIAnalyzer

    clf = CTIAnalyzer()._load_classifier()
    d = clf.predict_details([SAMPLES["ransomware"]])[0]
    assert d["top_category"] in CATEGORIES


def test_dl_model_roundtrip(settings):
    d = settings.models_dir / "dl"
    metas = sorted(d.glob("*.meta.json")) if d.exists() else []
    metas = [m for m in metas if (d / (m.name.replace(".meta.json", ".pt"))).exists()]
    if not metas:
        pytest.skip("no DL model")
    from cti_ai.classification.dl_models import TorchTextClassifier

    name = metas[0].name.replace(".meta.json", "")
    m = TorchTextClassifier.load(d, name)
    p = m.predict_proba(list(SAMPLES.values()))
    assert p.shape == (2, 4) and np.allclose(p.sum(1), 1, atol=1e-5)
