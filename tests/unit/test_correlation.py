"""Corrélation explicable entre rapports."""
from backend.correlation.engine import correlate

from .helpers import ioc, report, technique


def one(a, b):
    return correlate(a, [b])[0]


def test_shared_domain_links_two_reports_and_is_explained():
    a = report("CTI-001", text="phishing emails with a fake login page")
    b = report("CTI-002", text="payroll phishing wave", published_at="2026-12-06")
    row = one(a, b)
    assert row["linked"] and row["shared_iocs"] == [{"type": "domain", "value": "evil.example"}]
    assert row["shared_techniques"] == ["T1566.001"] and row["days_apart"] == 5
    assert "evil.example" in row["explanation"] and row["explanation"].startswith("Lien potentiel")


def test_url_host_matches_a_domain():
    a = report("CTI-001", iocs=[ioc("url", "https://evil.example/x", host="evil.example", host_type="domain")])
    assert one(a, report("CTI-002"))["shared_iocs"] == [{"type": "domain", "value": "evil.example"}]


def test_suspected_false_positives_never_link():
    suspect = [ioc("ipv4", "10.0.0.1", 0.2, suspect=True)]
    a = report("CTI-001", iocs=suspect, mitre=[], text="alpha server intrusion", published_at=None)
    b = report("CTI-002", iocs=suspect, mitre=[], text="unrelated botnet activity", published_at=None)
    row = one(a, b)
    assert not row["shared_iocs"] and not row["linked"] and row["days_apart"] is None


def test_shared_hosting_does_not_link():
    def on_pastebin(path):
        i = ioc("url", f"https://pastebin.com/{path}", host="pastebin.com", host_type="domain")
        i["flags"] = ["host_shared_hosting_service"]
        return [i]
    a = report("CTI-001", iocs=on_pastebin("a"), mitre=[], text="alpha", published_at=None)
    b = report("CTI-002", iocs=on_pastebin("b"), mitre=[], text="beta", published_at=None)
    assert not one(a, b)["linked"]


def test_results_are_sorted_linked_first():
    a = report("CTI-001", text="phishing emails")
    far = report("CTI-002", iocs=[], mitre=[technique("T1486", "Data Encrypted for Impact")], text="ransom note",
                 published_at="2020-01-01")
    near = report("CTI-003", text="phishing emails")
    assert [r["report_id"] for r in correlate(a, [far, near])] == ["CTI-003", "CTI-002"]
    assert correlate(a, []) == []
