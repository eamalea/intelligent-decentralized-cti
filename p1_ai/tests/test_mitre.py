import pytest

from cti_ai.evaluation.mitre_eval import dedupe_parent, ranking_metrics
from cti_ai.mitre.mapper import Evidence, MitreMapper
from cti_ai.mitre.rules import COMPILED


@pytest.fixture(scope="module")
def kb(kb_available):
    if not kb_available:
        pytest.skip("ATT&CK knowledge base not built")
    from cti_ai.mitre.knowledge_base import get_knowledge_base

    return get_knowledge_base()


@pytest.fixture(scope="module")
def rules_mapper(kb):
    return MitreMapper(kb, None, use_sources=("explicit_id", "expert_rule", "technique_name"))


def test_kb_version_and_lookup(kb):
    assert kb.version == "20.1"
    t = kb.technique("T1486")
    assert t["name"] == "Data Encrypted for Impact" and "Impact" in t["tactics"]
    assert kb.full_name("T1566.001") == "Phishing: Spearphishing Attachment"
    assert kb.technique("T9999") is None


def test_every_rule_points_to_an_existing_technique(kb):
    missing = [tid for tid, *_ in COMPILED if kb.technique(tid) is None]
    assert not missing, missing


def test_explicit_id_is_confirmed(rules_mapper):
    out = rules_mapper.map("The actor used technique T1059.001 during the intrusion.")
    s = {x.technique_id: x for x in out}["T1059.001"]
    assert s.status == "confirmed" and "explicit_id" in s.match_types


def test_single_rule_is_only_suggested(rules_mapper):
    out = {x.technique_id: x for x in rules_mapper.map("They deleted shadow copies with vssadmin.")}
    s = out["T1490"]
    assert s.status == "suggested" and s.evidence and s.evidence[0]["source"] == "expert_rule"
    assert "analyst" in s.justification


def test_corroborated_rule_is_confirmed(rules_mapper):
    text = "The operators ran vssadmin to delete shadow copies. Later, wbadmin removed the backup catalog."
    s = {x.technique_id: x for x in rules_mapper.map(text)}["T1490"]
    assert s.status == "confirmed"


def test_similarity_alone_never_confirms(kb):
    m = MitreMapper(kb, None, use_sources=("description_similarity",), sim_min=0.05)
    out = m.map("Adversaries may encrypt data on target systems to interrupt availability of system resources.",
                min_confidence=0.0)
    assert out and all(x.status == "suggested" for x in out)


def test_revoked_ids_resolve_to_successor(kb, rules_mapper):
    assert kb.resolve("T1562.001") == "T1685"
    assert kb.resolve("T1059.001") == "T1059.001" and kb.resolve("T9999") is None
    s = {x.technique_id: x for x in rules_mapper.map("Actors used T1562.001 to stop the EDR.")}["T1685"]
    assert s.status == "confirmed" and "revoked" in s.evidence[0]["detail"]


def test_evidence_offsets_point_into_text(rules_mapper):
    text = "Initial access. They used Mimikatz to dump LSASS memory."
    s = {x.technique_id: x for x in rules_mapper.map(text)}["T1003.001"]
    ev = s.evidence[0]
    assert text[ev["char_start"]:ev["char_end"]] == ev["text"]
    assert s.mitre_source["version"] == "20.1" and s.url.startswith("https://attack.mitre.org/")


def test_fusion_noisy_or():
    evs = [Evidence("expert_rule", 0.6, "a", 0, 1), Evidence("ml_model", 0.5, "a", 0, 1)]
    conf, status, srcs = MitreMapper.fuse(evs)
    assert abs(conf - (1 - 0.4 * 0.5)) < 1e-6 and status == "confirmed" and srcs == ["expert_rule", "ml_model"]


def test_unknown_ids_ignored_and_empty_text(rules_mapper):
    assert all(x.technique_id != "T9999" for x in rules_mapper.map("We saw T9999 here."))
    assert rules_mapper.map("nothing relevant at all here.") == []


def test_ranking_metrics():
    r = ranking_metrics(["T1", "T2", "T3"], {"T2", "T9"}, ks=(1, 3))
    assert r["P@1"] == 0 and abs(r["P@3"] - 1 / 3) < 1e-9 and r["R@3"] == 0.5 and r["RR"] == 0.5
    assert dedupe_parent(["T1059.001", "T1059.003", "T1003"]) == ["T1059", "T1003"]


def test_sentence_model_loads_and_predicts(settings, kb):
    from cti_ai.mitre.mapper import TechniqueSentenceModel

    d = settings.models_dir / "mitre"
    if not (d / "technique_sentence_model.joblib").exists():
        pytest.skip("sentence model not trained")
    m = TechniqueSentenceModel.load(d)
    p = m.predict_proba(["The malware uses PowerShell to download additional payloads."])
    assert p.shape == (1, len(m.classes)) and abs(p.sum() - 1) < 1e-6
    full = MitreMapper(kb, m)
    ids = [x.technique_id for x in full.map("The malware deletes shadow copies using vssadmin.exe.")]
    assert "T1490" in ids
