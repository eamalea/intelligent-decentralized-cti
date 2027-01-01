import json

import pytest

from cti_ai.evaluation.ioc_eval import evaluate_ioc_extraction
from cti_ai.ioc import IOCExtractor, extract_iocs
from cti_ai.ioc.validators import validate_domain, validate_hash, validate_ipv4, validate_url


def values(res, typ=None, keep_fp=False):
    return {i.value for i in res.iocs if (typ is None or i.type == typ) and (keep_fp or not i.suspected_false_positive)}


# ------------------------------------------------------------------ normal cases
def test_defanged_url_ip_domain_are_refanged_and_normalised():
    r = extract_iocs("C2: hxxps://Evil-Domain[.]com/gate.php and 185.220.101[.]4:443; host bad[.]example[.]ru")
    assert "https://evil-domain.com/gate.php" in values(r, "url")
    assert "185.220.101.4" in values(r, "ipv4")
    assert "bad.example.ru" in values(r, "domain")
    ip = next(i for i in r.iocs if i.type == "ipv4")
    assert ip.defanged and ip.attributes["port"] == 443


def test_hashes_are_lowercased_and_typed():
    h = "9F2C3A1B7D4E5F60718293A4B5C6D7E8F9A0B1C2D3E4F5A6B7C8D9E0F1A2B3C4"
    r = extract_iocs(f"SHA256 {h} and MD5 5d41402abc4b2a76b9719d911017c592")
    assert h.lower() in values(r, "sha256")
    assert "5d41402abc4b2a76b9719d911017c592" in values(r, "md5")


def test_offsets_point_to_original_text_and_context_is_kept():
    text = "prefix text hxxp://a-bad[.]site/x.php suffix"
    r = extract_iocs(text, report_id="r1", source="unit")
    u = next(i for i in r.iocs if i.type == "url")
    assert text[u.start:u.end] == u.raw
    assert u.raw in u.context
    assert u.provenance["report_id"] == "r1" and u.provenance["extractor"].startswith("ioc-hybrid")


def test_deduplication_keeps_all_occurrences():
    r = extract_iocs("Beacon to 185.220.101[.]4. Then to 185.220.101.4 again and 185.220.101.4.")
    ips = [i for i in r.iocs if i.type == "ipv4"]
    assert len(ips) == 1 and ips[0].count == 3 and len(ips[0].occurrences) == 3
    assert any(x["code"] == "mixed_defanging" for x in r.inconsistencies)


# ------------------------------------------------------------------ edge cases
@pytest.mark.parametrize("bad", ["256.1.1.1", "1.2.3", "1.2.3.4.5", "999.999.999.999"])
def test_invalid_ipv4_not_extracted(bad):
    assert not values(extract_iocs(f"value {bad} here"), "ipv4", keep_fp=True)


def test_hash_boundaries_sha1_and_sha512_not_split():
    sha1 = "3b18e512dba79e4c8300dd08aeb37f8e728b8dad"
    sha512 = "a" * 64 + "b" * 64
    r = extract_iocs(f"sha1 {sha1} sha512 {sha512}")
    assert not values(r, "md5", keep_fp=True) and not values(r, "sha256", keep_fp=True)


def test_url_trailing_punctuation_and_parentheses():
    r = extract_iocs("See (http://malware-drop.club/p.php?id=7). Also http://x-bad.top/a.")
    assert "http://malware-drop.club/p.php?id=7" in values(r, "url")
    assert "http://x-bad.top/a" in values(r, "url")


def test_onion_and_www_normalisation():
    onion = "vsociethok6sbprvevl4dlwbqrzyhxcxaqpvcqt5belwvsuxaxsutyad.onion"
    assert validate_domain(onion).valid
    assert validate_domain("www.vinoymas.ch").value == "vinoymas.ch"
    assert not validate_domain("abc.onion").valid
    assert not validate_domain("xxx.xxx").valid


def test_validators_directly():
    assert validate_ipv4("010.001.002.003").value == "10.1.2.3"
    assert "documentation_range" in validate_ipv4("192.0.2.1").flags
    assert validate_url("hxxp://x.com".replace("hxxp", "http")).value == "http://x.com/"
    assert not validate_url("http://not_a_host/").valid
    assert "low_entropy" in validate_hash("0" * 32, 32).flags
    assert not validate_hash("g" * 32, 32).valid


# ------------------------------------------------------------- false positives
@pytest.mark.parametrize("text,typ,val", [
    ("tool version 2.10.4.1 released", "ipv4", "2.10.4.1"),
    ("lateral movement to 10.10.5.20", "ipv4", "10.10.5.20"),
    ("the attachment invoice.zip was opened", "domain", "invoice.zip"),
    ("it calls System.IO and WScript.Shell", "domain", "wscript.shell"),
    ("example 203.0.113.50 in docs", "ipv4", "203.0.113.50"),
    ("placeholder 00000000000000000000000000000000", "md5", "0" * 32),
    ("DNS resolver 8.8.8.8 queried", "ipv4", "8.8.8.8"),
])
def test_false_positives_are_flagged_not_hidden(text, typ, val):
    r = extract_iocs(text)
    match = [i for i in r.iocs if i.type == typ and i.value == val]
    assert match, "candidate should be kept for transparency"
    assert match[0].suspected_false_positive and match[0].false_positive_reasons


def test_hash_label_mismatch_is_reported_as_inconsistency():
    r = extract_iocs("SHA256: 0123456789abcdef0123456789abcdef")
    assert any(x["code"] == "hash_label_mismatch" for x in r.inconsistencies)


def test_keep_false_positives_false_filters_them():
    r = IOCExtractor(keep_false_positives=False).extract("internal 10.0.0.5 and C2 45.137.21[.]9")
    assert values(r, "ipv4", keep_fp=True) == {"45.137.21.9"}


def test_empty_and_type_errors():
    assert extract_iocs("").iocs == []
    with pytest.raises(TypeError):
        IOCExtractor().extract(None)  # type: ignore[arg-type]


def test_synthetic_gold_set_is_perfect(settings):
    path = settings.data_dir / "splits/ioc_synthetic.jsonl"
    if not path.exists():
        pytest.skip("dataset not built")
    docs = [json.loads(l) for l in path.read_text("utf-8").splitlines()]
    res = evaluate_ioc_extraction(docs)
    assert res["micro"]["f1"] == 1.0, res["errors_sample"]


def test_reserved_example_domains_are_kept_and_flagged():
    """RFC 2606 names (used by the project specification) are extracted, and flagged as fictitious."""
    res = extract_iocs("A phishing campaign used attack.example and hxxps://login[.]attack[.]example/verify")
    found = {(i.type, i.value): i for i in res.iocs}
    dom = found[("domain", "attack.example")]
    assert "reserved_tld" in dom.flags
    assert found[("url", "https://login.attack.example/verify")].suspected_false_positive is False
    assert not extract_iocs("see the file notes.unknowntld").iocs
