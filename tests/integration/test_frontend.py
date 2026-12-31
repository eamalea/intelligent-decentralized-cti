"""Interface Streamlit exécutée sans navigateur, contre une vraie API HTTP."""
from __future__ import annotations

import threading
import time

import pytest
import uvicorn
from streamlit.testing.v1 import AppTest

from backend.main import create_app
from backend.service import CtiService
from tests.conftest import KEYS, ROOT, free_port, make_settings


def open_app(monkeypatch, url: str, demo: bool = True) -> AppTest:
    monkeypatch.setenv("API_URL", url)
    monkeypatch.setenv("DEMO_MODE", str(demo).lower())
    for org, key in KEYS.items():
        monkeypatch.setenv(f"ORG_{org}_API_KEY", key)
    return AppTest.from_file(str(ROOT / "frontend" / "app.py"), default_timeout=60).run()


def texts(app: AppTest) -> str:
    kinds = (app.title, app.header, app.subheader, app.markdown, app.caption, app.info, app.error, app.success)
    return "\n".join(e.value for kind in kinds for e in kind)


@pytest.fixture
def live(analyzer, chain_node, tmp_path):
    service = CtiService(make_settings(tmp_path, chain_node), analyzer=analyzer)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(service), port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    yield service, f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)
    service.storage.close()


def click(app: AppTest, label: str) -> AppTest:
    next(b for b in app.button if b.label == label).click()
    return app.run()


def test_vote_from_the_interface(live, monkeypatch, demo_reports):
    service, url = live
    rid = service.analyze_new("A", demo_reports[0])["report_id"]
    service.submit("A", rid)
    app = open_app(monkeypatch, url)
    assert not app.exception and "Votre vote est attendu" not in texts(app)  # A est l'émettrice
    for org in "BC":
        app.sidebar.radio(key="org").set_value(org).run()
        assert "Votre vote est attendu" in texts(app)
        click(app, "Examiner et voter")
        click(app, "Approuver")
        assert not app.exception and "Vote enregistré." in texts(app)
        app = open_app(monkeypatch, url) if org == "B" else app
    assert service.status(rid)["status"] == "VALIDATED"


def test_imported_markdown_is_neutralised(live, monkeypatch):
    service, url = live
    report = service.import_report("A", {"title": "![x](http://pisteur.example/p.png) phishing", "text": "x" * 20})
    service.analyze("A", report["report_id"])
    app = open_app(monkeypatch, url)
    app.session_state["selected"] = report["report_id"]
    service.submit("A", report["report_id"])
    app.sidebar.radio(key="org").set_value("B").run()
    assert "![x](" not in texts(app)


def test_api_down_and_missing_key(monkeypatch):
    app = open_app(monkeypatch, "http://127.0.0.1:9")
    assert not app.exception and "API injoignable" in texts(app)
    app = open_app(monkeypatch, "http://127.0.0.1:9", demo=False)
    assert not app.exception and "Saisir la clé" in texts(app)
