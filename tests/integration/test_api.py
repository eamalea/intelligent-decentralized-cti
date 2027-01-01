"""Routes REST : droits, erreurs et parcours complet A/B/C avec les vrais modules."""
import json

import pytest

from backend.errors import MispUnavailable
from backend.misp.mock import MockMispClient

TEXT = "A phishing campaign used attack.example to steal credentials from employees of several companies."


def analyzed(api, body, org="A"):
    response = api(org).post("/reports/analyze", body)
    assert response.status_code == 200, response.text
    return response.json()


def submitted(api, body):
    rid = analyzed(api, body)["report_id"]
    assert api("A").post(f"/reports/{rid}/submit").status_code == 200
    return rid


# ------------------------------------------------------------- bout en bout
def test_full_scenario(api, demo_reports):
    """Rapport -> NLP -> ML -> MITRE -> MISP -> Ethereum -> votes -> score -> corrélation."""
    report = analyzed(api, demo_reports[0])
    rid = report["report_id"]
    assert rid == "CTI-001" and report["status"] == "ANALYZED" and report["category"] == "phishing"

    iocs = {(i["type"], i["value"]): i for i in report["analysis"]["iocs"]}
    assert ("url", "https://portal.secure-invoice.example/verify") in iocs
    assert ("domain", "portal.secure-invoice.example") in iocs
    assert ("md5", "3f9a1c7be2d84560a7f1e6c3928b4d05") in iocs
    assert iocs[("ipv4", "192.168.10.24")]["suspected_false_positive"] is True
    assert "non_routable_ip" in [i["code"] for i in report["analysis"]["inconsistencies"]]
    assert {"T1566", "T1566.001"} <= set(report["mitre_techniques"])
    assert all(m["justification"] and m["evidence"][0]["text"] for m in report["analysis"]["mitre"])
    before = report["reliability"]
    assert before["provisional"] is True

    event = api("A").post(f"/reports/{rid}/misp")
    assert event.status_code == 201 and event.json()["report_id"] == rid
    assert api("B").get(f"/reports/{rid}/misp").json()["event_id"] == event.json()["event_id"]

    status = api("A").post(f"/reports/{rid}/submit").json()
    assert status["status"] == "PENDING" and status["chain"]["report_hash"].startswith("0x")
    assert api("A").post(f"/reports/{rid}/vote", {"approve": True}).status_code == 403
    assert api("B").post(f"/reports/{rid}/vote", {"approve": True, "comment": "Domaine vérifié"}).json()["status"] == "PENDING"
    assert api("B").post(f"/reports/{rid}/vote", {"approve": False}).status_code == 409
    final = api("C").post(f"/reports/{rid}/vote", {"approve": True}).json()
    assert final["status"] == "VALIDATED"
    assert [v["approve"] for v in final["votes"]] == [True, True] and final["votes"][0]["comment"] == "Domaine vérifié"
    assert [e["event"] for e in final["chain"]["events"]][-1] == "ReportFinalized"

    v = {c["symbol"]: c["value"] for c in final["reliability"]["components"]}
    assert v["R"] == 50 and v["V"] == 100 and final["reliability"]["provisional"] is False
    assert final["reliability"]["score"] == pytest.approx(0.3 * v["R"] + 0.3 * v["Q"] + 0.4 * v["V"], abs=0.1)
    assert final["reliability"]["score"] > before["score"]
    reputation = api("A").get("/organizations/A/reputation").json()
    assert reputation["reputation"] == 55 and reputation["history"][0]["report_id"] == rid

    assert api("C").post(f"/reports/{rid}/verify", {}).json()["intact"] is True

    second = analyzed(api, demo_reports[1], org="B")
    link = api("B").get(f"/reports/{second['report_id']}/correlations").json()[0]
    assert link["report_id"] == rid and link["linked"] is True
    assert {"type": "domain", "value": "portal.secure-invoice.example"} in link["shared_iocs"]
    known = {i["value"]: i["known_in"] for i in second["analysis"]["iocs"] if i["known_in"]}
    assert known == {"portal.secure-invoice.example": [rid, f"MISP #{event.json()['event_id']}"]}

    assert [r["status"] for r in api("C").get("/reports").json()] == ["VALIDATED", "ANALYZED"]
    actions = [a["action"] for a in api("A").get(f"/reports/{rid}/audit").json()]
    assert actions == ["import", "analyze", "misp_publish", "submit", "vote", "vote"]


def test_specification_example(api):
    """Exemple du cahier des charges, section 8.2."""
    report = analyzed(api, {"title": "Phishing campaign", "text": "A phishing campaign used attack.example..."})
    assert report["category"] == "phishing" and {"type": "domain", "value": "attack.example"} in report["iocs"]


# ---------------------------------------------------------------- décisions
@pytest.mark.parametrize("votes, status, reputation", [
    ((False, False), "REJECTED", 42), ((True, False), "DISPUTED", 50)])
def test_rejection_and_dispute(api, demo_reports, votes, status, reputation):
    rid = submitted(api, demo_reports[2])
    for org, approve in zip("BC", votes):
        result = api(org).post(f"/reports/{rid}/vote", {"approve": approve})
    assert result.json()["status"] == status
    assert api("A").get("/organizations/A/reputation").json()["reputation"] == reputation
    retry = api("A").post(f"/reports/{rid}/submit")
    if status == "DISPUTED":
        assert retry.status_code == 200 and retry.json()["chain"]["round"] == 2
        assert retry.json()["votes"][0]["voted"] is False
    else:
        assert retry.status_code == 409


def test_incomplete_vote(make_api, make_node, demo_reports):
    api = make_api(make_node)
    rid = submitted(api, demo_reports[0])
    api("B").post(f"/reports/{rid}/vote", {"approve": True})
    assert api("A").post(f"/reports/{rid}/finalize").status_code == 409
    make_node.increase_time(7 * 24 * 3600 + 1)
    assert api("A").post(f"/reports/{rid}/finalize").json()["status"] == "INCOMPLETE"


# ----------------------------------------------------------------- intégrité
def test_modified_report_breaks_integrity(api, demo_reports):
    rid = submitted(api, demo_reports[0])
    text = api("B").get(f"/reports/{rid}").json()["text"]
    assert api("B").post(f"/reports/{rid}/verify", {"text": text}).json()["intact"] is True
    assert api("B").post(f"/reports/{rid}/verify", {"text": text.replace("finance", "human")}).json()["intact"] is False
    assert api("B").post(f"/reports/{rid}/verify", {}).json()["intact"] is True  # rien n'a été enregistré

    stored = api.service.storage.get(rid)  # altération directe de la base, hors API
    api.service.storage.save({**stored, "text": stored["text"] + " (modifié)"})
    checks = {c["copy"]: c["valid"] for c in api("B").post(f"/reports/{rid}/verify", {}).json()["checks"]}
    assert checks == {"Base applicative": False, "Copie MISP": True}


def test_no_report_content_on_chain(api, demo_reports, chain_node):
    from web3 import Web3

    submitted(api, demo_reports[0])
    w3 = Web3(Web3.HTTPProvider(chain_node.url))
    payloads = b"".join(bytes(tx["input"]) for n in range(w3.eth.block_number + 1)
                        for tx in w3.eth.get_block(n, full_transactions=True)["transactions"])
    assert b"secure-invoice" not in payloads and b"CTI-001" not in payloads


# ------------------------------------------------------------ droits et erreurs
def test_authentication(api):
    for headers in ({}, {"X-API-Key": "faux"}):
        response = api.client.get("/api/v1/reports", headers=headers)
        assert response.status_code == 401 and response.json()["error"] == "unauthorized"
    assert api.client.get("/health").status_code == 200


def test_only_the_owner_acts_on_a_report(api):
    rid = api("A").post("/reports", {"title": "Phishing", "text": TEXT}).json()["report_id"]
    assert api("B").post("/reports/analyze", {"report_id": rid}).status_code == 403
    analyzed(api, {"report_id": rid})
    assert api("B").post(f"/reports/{rid}/misp").status_code == 403
    assert api("B").post(f"/reports/{rid}/submit").status_code == 403


def test_order_of_operations_is_enforced(api):
    rid = api("A").post("/reports", {"title": "Phishing", "text": TEXT}).json()["report_id"]
    for path in ("misp", "submit"):
        assert api("A").post(f"/reports/{rid}/{path}").status_code == 409
    assert api("B").post(f"/reports/{rid}/vote", {"approve": True}).status_code == 409
    assert api("A").get(f"/reports/{rid}/correlations").status_code == 409
    analyzed(api, {"report_id": rid})
    assert api("A").post(f"/reports/{rid}/submit").status_code == 200  # crée aussi l'événement MISP
    assert api("A").get(f"/reports/{rid}").json()["misp_event_id"] == "1"
    assert api("A").post("/reports/analyze", {"report_id": rid}).status_code == 409
    assert api("A").post(f"/reports/{rid}/submit").status_code == 409


def test_duplicates_and_unknown_resources(api):
    api("A").post("/reports", {"title": "Phishing", "text": TEXT})
    duplicate = api("B").post("/reports", {"title": "PHISHING", "text": TEXT + "\r\n"})
    assert duplicate.status_code == 409 and duplicate.json()["details"]["report_id"] == "CTI-001"
    assert api("A").get("/reports/CTI-999").status_code == 404
    assert api("A").get("/organizations/Z/reputation").status_code == 404


@pytest.mark.parametrize("path, body", [
    ("/reports", {"title": "x"}), ("/reports", {"title": "Titre", "text": TEXT, "inconnu": 1}),
    ("/reports", {"title": "Titre", "text": TEXT, "source_url": "javascript:alert(1)"}),
    ("/reports/analyze", {}), ("/reports/analyze", {"report_id": "CTI-001", "title": "Titre", "text": TEXT})])
def test_invalid_requests(api, path, body):
    assert api("A").post(path, body).status_code == 422


def test_known_iocs_and_contradictions_are_flagged(api):
    first = analyzed(api, {"title": "Phishing campaign", "text": TEXT})
    api("A").post(f"/reports/{first['report_id']}/misp")
    second = analyzed(api, {"title": "Ransomware encrypts file servers", "text":
                            "The ransomware encrypted file servers, deleted shadow copies and demanded a ransom in "
                            "bitcoin. The payload was hosted on attack.example."}, org="B")
    ioc = next(i for i in second["analysis"]["iocs"] if i["value"] == "attack.example")
    assert ioc["known_in"] == ["CTI-001", "MISP #1"]
    assert [a["code"] for a in second["analysis"]["alerts"]] == ["category_conflict"]


# ---------------------------------------------------------- pannes simulées
def test_blockchain_down(make_api):
    api = make_api(None)
    rid = analyzed(api, {"title": "Phishing", "text": TEXT})["report_id"]
    response = api("A").post(f"/reports/{rid}/submit")
    assert response.status_code == 503 and response.json()["error"] == "blockchain_unavailable"
    assert api("A").get(f"/reports/{rid}").json()["misp"] is None  # aucun événement orphelin
    assert api("A").get("/reports").status_code == 200
    assert api("A").get("/organizations").json()[0]["reputation"] is None
    assert api.client.get("/health").json()["blockchain"]["available"] is False


class BrokenMisp(MockMispClient):
    down = True

    def _check(self):
        if self.down:
            raise MispUnavailable("MISP injoignable.")

    def search_iocs(self, values):
        self._check()
        return super().search_iocs(values)

    def create_event(self, event):
        self._check()
        return super().create_event(event)


def test_misp_down_then_back(make_api, chain_node, tmp_path):
    misp = BrokenMisp(tmp_path / "m.json")
    api = make_api(chain_node, misp=misp)
    report = analyzed(api, {"title": "Phishing", "text": TEXT})
    assert "misp_search_skipped" in [a["code"] for a in report["analysis"]["alerts"]]
    response = api("A").post(f"/reports/{report['report_id']}/submit")
    assert response.status_code == 503 and response.json()["error"] == "misp_unavailable"
    misp.down = False
    assert api("A").post(f"/reports/{report['report_id']}/submit").json()["status"] == "PENDING"


def test_event_created_before_a_crash_is_reused(api):
    """L'événement existe dans MISP mais la base n'a pas enregistré son identifiant."""
    rid = analyzed(api, {"title": "Phishing", "text": TEXT})["report_id"]
    first = api("A").post(f"/reports/{rid}/misp").json()["event_id"]
    api.service.storage.save({**api.service.storage.get(rid), "misp": None})
    assert api("A").post(f"/reports/{rid}/misp").json()["event_id"] == first
    assert len(json.loads(api.service.settings.mock_misp_path.read_text("utf-8"))) == 1


def test_redeployed_contract_requires_a_new_submission(make_api, make_node, demo_reports):
    api = make_api(make_node)
    rid = submitted(api, demo_reports[0])
    make_node.stop()
    down = api("A").get(f"/reports/{rid}/status").json()
    assert down["chain_available"] is False and down["status"] == "PENDING" and down["warnings"]
    make_node.start()
    make_node.deploy()
    status = api("A").get(f"/reports/{rid}/status").json()
    assert status["status"] == "ANALYZED" and "redéployé" in status["warnings"][0]
    assert api("A").post(f"/reports/{rid}/submit").json()["status"] == "PENDING"


def test_unexpected_error_hides_details(api, monkeypatch):
    monkeypatch.setattr(api.service.storage, "all", lambda: 1 / 0)
    response = api("A").get("/reports")
    assert response.status_code == 500 and "division" not in response.text


def test_openapi_lists_the_contract(api):
    paths = api.client.get("/openapi.json").json()["paths"]
    for method, path in [("post", "/reports"), ("post", "/reports/analyze"), ("get", "/reports"),
                         ("get", "/reports/{report_id}"), ("post", "/reports/{report_id}/submit"),
                         ("post", "/reports/{report_id}/vote"), ("get", "/reports/{report_id}/status"),
                         ("get", "/reports/{report_id}/correlations"), ("get", "/organizations"),
                         ("get", "/organizations/{org_id}/reputation")]:
        assert method in paths["/api/v1" + path]
