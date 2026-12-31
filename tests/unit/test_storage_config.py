"""Base locale, configuration et secrets."""
import subprocess

import pytest

from backend.config import ROOT, ConfigError, load_settings
from backend.service import content_fingerprint
from backend.storage import Storage


def write_env(tmp_path, monkeypatch, **values):
    for name in ("MISP_MODE", "MISP_URL", "MISP_API_KEY", "ORG_A_API_KEY", "ORG_B_API_KEY", "ORG_C_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    defaults = {"ORG_A_API_KEY": "a", "ORG_B_API_KEY": "b", "ORG_C_API_KEY": "c"}
    path = tmp_path / ".env"
    path.write_text("\n".join(f"{k}={v}" for k, v in (defaults | values).items()), "utf-8")
    return path


def test_storage_numbers_reports_and_keeps_audit(tmp_path):
    store = Storage(tmp_path / "a" / "db.sqlite3")
    first = store.insert("f1", {"title": "é"})
    assert first["report_id"] == "CTI-001" and store.insert("f2", {})["report_id"] == "CTI-002"
    store.save({**first, "title": "ü"})
    store.log("A", "import", "CTI-001", x=1)
    store.close()
    store = Storage(tmp_path / "a" / "db.sqlite3")
    assert store.get("CTI-001")["title"] == "ü" and store.get("CTI-999") is None
    assert store.audit("CTI-001")[0]["details"] == {"x": 1}
    store.close()


def test_fingerprint_ignores_case_and_spacing():
    assert content_fingerprint("Titre", "Un  texte\r\nici") == content_fingerprint("TITRE", "un texte ici ")
    assert content_fingerprint("Titre", "Un texte") != content_fingerprint("Titre", "Un autre texte")


def test_config_refuses_missing_or_shared_keys(tmp_path, monkeypatch):
    with pytest.raises(ConfigError, match="init_env"):
        load_settings(write_env(tmp_path, monkeypatch, ORG_B_API_KEY="replace-me"))
    with pytest.raises(ConfigError, match="différentes"):
        load_settings(write_env(tmp_path, monkeypatch, ORG_B_API_KEY="a"))


def test_config_checks_misp_mode(tmp_path, monkeypatch):
    with pytest.raises(ConfigError, match="MISP_API_KEY"):
        load_settings(write_env(tmp_path, monkeypatch, MISP_MODE="real", MISP_URL="https://misp"))
    with pytest.raises(ConfigError, match="mock"):
        load_settings(write_env(tmp_path, monkeypatch, MISP_MODE="autre"))
    settings = load_settings(write_env(tmp_path, monkeypatch, MISP_MODE="real", MISP_URL="https://misp",
                                       MISP_API_KEY="s3cret"))
    assert "s3cret" not in repr(settings)


def test_no_secret_file_is_tracked_by_git():
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if tracked.returncode:
        pytest.skip("pas de dépôt Git")
    names = [n.rsplit("/", 1)[-1] for n in tracked.stdout.splitlines()]
    assert ".env" not in names
    assert not [n for n in names if n.endswith((".pem", ".key", ".sqlite3"))]
