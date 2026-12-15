import numpy as np
import pytest

from cti_ai.data.labeling import label_entity, sentence_category
from cti_ai.labels import CATEGORIES

from .conftest import read_jsonl


@pytest.mark.parametrize("typ,desc,expected", [
    ("malware", "X is a ransomware family that encrypts files.", "ransomware"),
    ("malware", "X is a wiper used to destroy data.", "malware"),
    ("malware", "X is a banking trojan.", "malware"),
    ("malware", "X is a loader. It has delivered ransomware.", None),  # ambiguous -> excluded
    ("malware", "X is an open-source post-exploitation framework.", None),
    ("intrusion-set", "X is a ransomware group.", None),  # only software carries a software label
])
def test_software_labels(typ, desc, expected):
    lab = label_entity({"attack_id": "S0", "name": "X", "type": typ, "description": desc, "domains": ["enterprise"]})
    assert lab["category"] == expected
    assert lab["rule"] and "annotation_status" in lab


@pytest.mark.parametrize("tid,expected", [
    ("T1566.001", "phishing"), ("T1598.003", "phishing"), ("T1190", "vulnerability_exploitation"),
    ("T1068", "vulnerability_exploitation"), ("T1059.001", None), ("T1486", None)])
def test_sentence_category_follows_mitre_mapping(tid, expected):
    assert sentence_category(tid) == expected


@pytest.fixture(scope="module")
def corpus(settings):
    p = settings.data_dir / "processed/corpus_attack.jsonl"
    if not p.exists():
        pytest.skip("corpus not built")
    return read_jsonl(p)


REQUIRED = {"report_id", "report_text", "threat_category", "extracted_iocs", "mitre_techniques", "source",
            "provenance", "collection_date", "annotation_status"}


def test_corpus_fields_and_labels(corpus):
    for d in corpus:
        assert REQUIRED <= d.keys()
        assert d["threat_category"] in CATEGORIES
        assert d["split"] in ("train", "val", "test")
    assert len({d["report_id"] for d in corpus}) == len(corpus)


def test_no_group_or_entity_leakage_between_splits(corpus):
    by = {s: {d["group_id"] for d in corpus if d["split"] == s} for s in ("train", "val", "test")}
    ents = {s: {d["entity_stix_id"] for d in corpus if d["split"] == s} for s in ("train", "val", "test")}
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        assert not by[a] & by[b]
        assert not ents[a] & ents[b]


def test_no_shortcut_between_categories(corpus):
    """The masked subject is the same in every class, and phishing/exploitation
    sentences never appear in ransomware/malware documents."""
    corpus = [d for d in corpus if d["source_type"] == "attack_procedures"]
    for d in corpus:
        cats = {sentence_category(t) for t in d["mitre_techniques"]}
        if d["threat_category"] in ("phishing", "vulnerability_exploitation"):
            assert cats == {d["threat_category"]}
        else:
            assert cats == {None}
    for c in CATEGORIES:
        texts = [d["report_text"] for d in corpus if d["threat_category"] == c]
        assert sum("the threat" in t for t in texts) / len(texts) > 0.8


def test_definition_texts_are_training_only(corpus):
    defs = [d for d in corpus if d["source_type"] == "attack_description"]
    assert defs and all(d["split"] == "train" for d in defs)


def test_external_and_synthetic_sets(settings):
    cisa = read_jsonl(settings.data_dir / "splits/external_test_cisa.jsonl")
    syn = read_jsonl(settings.data_dir / "splits/ioc_synthetic.jsonl")
    assert all(d["source_type"] == "cisa_advisory" and not d["is_synthetic"] for d in cisa)
    assert all(d["is_synthetic"] and d["annotation_status"] == "gold_synthetic" for d in syn)
    import re
    assert all(not re.search(r"\bT\d{4}\b", d["report_text_masked"]) for d in cisa)


def test_linear_explanation_is_exact(settings):
    if not (settings.models_dir / "ml/logreg.joblib").exists():
        pytest.skip("logreg not trained")
    from cti_ai.classification.ml_models import SklearnTextClassifier
    from cti_ai.explain.explainers import _unwrap_linear, linear_contributions, sentence_occlusion

    m = SklearnTextClassifier.load(settings.models_dir / "ml", "logreg")
    text = "The malware encrypts files and drops a ransom note. It deletes shadow copies with vssadmin."
    feats, clf = _unwrap_linear(m)
    x = feats.transform([text])
    k = 1
    logit = float(np.asarray(x @ clf.coef_[k]).ravel()[0] + clf.intercept_[k])
    contrib = x.multiply(clf.coef_[k]).sum() + clf.intercept_[k]
    assert np.isclose(logit, contrib)
    exp = linear_contributions(m, text, k)
    assert exp["method"] == "exact_linear_contributions" and exp["top_supporting_features"]
    occ = sentence_occlusion(m, text, k)
    assert occ["method"] == "sentence_occlusion"
