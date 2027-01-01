"""Les deux adaptateurs MISP passent les mêmes tests.

``real`` utilise la vraie bibliothèque PyMISP contre un petit serveur HTTP qui reproduit les
routes MISP utilisées. Pour tester une instance réelle, définir MISP_TEST_URL et MISP_TEST_KEY.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.blockchain.canonical import canonical_bytes
from backend.errors import MispAuthError, MispUnavailable, NotFound
from backend.misp.mapping import build_event, normalize_event
from backend.misp.mock import MockMispClient
from backend.misp.real import RealMispClient
from tests.unit.helpers import ioc, report

KEY = "k" * 40


class FakeMisp(BaseHTTPRequestHandler):
    """Routes et formats de réponse de MISP 2.5 utilisés par l'adaptateur."""

    events: dict[str, dict] = {}

    def log_message(self, *_):
        pass

    def _send(self, body, status=200):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}") if length else {}
        if self.headers.get("Authorization") != KEY:
            return self._send({"name": "Authentication failed.", "message": "Authentication failed.",
                               "url": self.path}, 403)
        path = self.path.strip("/")
        if path.startswith("servers/getVersion"):
            return self._send({"version": "2.5.12", "pymisp_recommended_version": "2.5.12", "perm_sync": True,
                               "perm_sighting": True, "perm_galaxy_editor": True, "request_encoding": [],
                               "filter_sightings": True})
        if path.startswith("users/view/me"):
            return self._send({"User": {"id": "1", "email": "cti@misp.example", "org_id": "1"},
                               "Role": {"id": "1", "name": "User", "perm_add": True}, "UserSetting": []})
        if path.startswith("events/add"):
            event_id = str(len(self.events) + 1)
            event = body.get("Event", body)
            self.events[event_id] = {**event, "id": event_id, "uuid": event.get("uuid") or str(uuid.uuid4())}
            return self._send({"Event": self._public(event_id)})
        if path.startswith("events/view/"):
            event_id = path.split("/")[2]
            if event_id not in self.events:
                return self._send({"name": "Invalid event", "message": "Invalid event", "url": self.path}, 404)
            return self._send({"Event": self._public(event_id)})
        if path.startswith("attributes/restSearch"):
            found = []
            for event_id, event in self.events.items():
                if body.get("eventid") not in (None, event_id):
                    continue
                for attribute in event.get("Attribute", []):
                    if body.get("value") and attribute["value"] not in body["value"]:
                        continue
                    if body.get("type") and attribute["type"] != body["type"]:
                        continue
                    row = {**attribute, "event_id": event_id}
                    if not body.get("withAttachments"):
                        row.pop("data", None)
                    found.append(row)
            return self._send({"response": {"Attribute": found}})
        return self._send({"message": "not found"}, 404)

    def _public(self, event_id):
        event = self.events[event_id]
        return {**event, "Attribute": [{k: v for k, v in a.items() if k != "data"} for a in event["Attribute"]]}

    do_GET = do_POST = _handle


@pytest.fixture
def misp_url():
    FakeMisp.events = {}
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeMisp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


@pytest.fixture(params=["mock", "real"])
def client(request, tmp_path):
    if request.param == "mock":
        return MockMispClient(tmp_path / "misp.json")
    return RealMispClient(request.getfixturevalue("misp_url"), KEY)


def sample():
    return report(iocs=[ioc("domain", "evil.example"), ioc("ipv4", "45.1.2.3"), ioc("sha256", "ab" * 32),
                        ioc("md5", "cd" * 16), ioc("url", "https://evil.example/x"),
                        ioc("ipv4", "10.0.0.1", 0.2, suspect=True)])


def test_event_round_trip_keeps_iocs_tags_and_provenance(client):
    r = sample()
    event = client.get_event(client.create_event(build_event(r, canonical_bytes(r)))["event_id"])
    assert event["report_id"] == "CTI-001" and event["info"].startswith("[CTI-001]")
    by_value = {a["value"]: a for a in event["attributes"]}
    assert by_value["45.1.2.3"]["type"] == "ip-dst" and by_value["45.1.2.3"]["to_ids"] is True
    assert by_value["10.0.0.1"]["to_ids"] is False  # IOC douteux : jamais utilisé en détection
    assert by_value["https://cert.example/1"]["type"] == "link" and "CERT" in by_value
    assert 'misp-galaxy:mitre-attack-pattern="Spearphishing Attachment - T1566.001"' in event["tags"]
    assert 'cti-platform:category="phishing"' in event["tags"]


def test_search_finds_only_known_values(client):
    r = sample()
    event_id = client.create_event(build_event(r, canonical_bytes(r)))["event_id"]
    assert client.search_iocs(["evil.example", "absent.example"]) == {"evil.example": [event_id]}
    assert client.find_events("CTI-001") == [event_id] and client.find_events("CTI-404") == []


def test_canonical_copy_is_returned_unchanged(client):
    r = sample()
    event_id = client.create_event(build_event(r, canonical_bytes(r)))["event_id"]
    assert client.get_canonical(event_id) == canonical_bytes(r)


def test_unknown_event_raises_not_found(client):
    with pytest.raises(NotFound):
        client.get_event("999")


def test_health(client):
    assert client.health()["available"] is True


def test_mock_survives_a_restart(tmp_path):
    r = sample()
    event_id = MockMispClient(tmp_path / "m.json").create_event(build_event(r, canonical_bytes(r)))["event_id"]
    assert MockMispClient(tmp_path / "m.json").get_event(event_id)["report_id"] == "CTI-001"


def test_wrong_key_is_reported_as_an_authentication_error(misp_url):
    bad = RealMispClient(misp_url, "wrong")
    with pytest.raises(MispAuthError):
        bad.get_event("1")
    assert bad.health()["available"] is False


def test_unreachable_instance_is_reported():
    down = RealMispClient("http://127.0.0.1:9", KEY, timeout=1)
    with pytest.raises(MispUnavailable):
        down.search_iocs(["x"])


def test_galaxy_only_tags_are_kept():
    tag = 'misp-galaxy:mitre-attack-pattern="Phishing - T1566"'
    raw = {"Event": {"id": 1, "uuid": "u", "info": "i", "date": "2026-01-01",
                     "Galaxy": [{"GalaxyCluster": [{"tag_name": tag}]}]}}
    assert normalize_event(raw)["tags"] == [tag]


@pytest.mark.misp_real
@pytest.mark.skipif(not os.environ.get("MISP_TEST_URL"), reason="MISP_TEST_URL et MISP_TEST_KEY non définis")
def test_against_a_real_instance():
    client = RealMispClient(os.environ["MISP_TEST_URL"], os.environ["MISP_TEST_KEY"],
                            os.environ.get("MISP_TEST_VERIFY_SSL", "true").lower() != "false")
    r = {**sample(), "report_id": f"CTI-TEST-{uuid.uuid4().hex[:8]}"}
    event = client.create_event(build_event(r, canonical_bytes(r)))
    try:
        assert client.get_event(event["event_id"])["report_id"] == r["report_id"]
        assert event["event_id"] in client.search_iocs(["evil.example"])["evil.example"]
        assert client.get_canonical(event["event_id"]) == canonical_bytes(r)
    finally:
        client._api.delete_event(event["event_id"])
