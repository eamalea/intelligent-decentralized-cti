"""Représentation canonique soumise à la chaîne."""
import hashlib

from backend.blockchain.canonical import canonical_bytes, report_hash

from .helpers import ioc, report, technique


def test_hash_is_sha256_of_the_canonical_bytes():
    r = report()
    assert report_hash(r) == "0x" + hashlib.sha256(canonical_bytes(r)).hexdigest()


def test_order_and_duplicates_do_not_change_the_hash():
    a, b = ioc("domain", "a.example"), ioc("ipv4", "45.1.2.3")
    t1, t2 = technique("T1566"), technique("T1204")
    assert report_hash(report(iocs=[a, b], mitre=[t1, t2])) == report_hash(report(iocs=[b, a, a], mitre=[t2, t1]))


def test_mutable_state_is_excluded():
    r = report()
    assert report_hash(r) == report_hash({**r, "status": "VALIDATED", "misp": {"event_id": "4"}, "vote_comments": {}})


def test_any_content_change_breaks_the_hash():
    r = report()
    changed = [{**r, "text": r["text"] + " "}, {**r, "title": "Autre"}, {**r, "owner": "B"}, {**r, "source": None},
               report(iocs=[]), report(mitre=[]), report(analysis={"category": "malware"})]
    assert len({report_hash(x) for x in [r, *changed]}) == len(changed) + 1
    assert report_hash(r, text="modifié") != report_hash(r)
