"""Configuration lue dans l'environnement et le fichier .env (jamais versionné)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
ORG_IDS = ("A", "B", "C")
PLACEHOLDERS = {"", "replace-me", "change-me"}


class ConfigError(RuntimeError):
    """Configuration absente ou invalide."""


@dataclass(frozen=True)
class Settings:
    org_api_keys: dict[str, str]
    database_path: Path = ROOT / "var" / "cti.sqlite3"
    misp_mode: str = "mock"
    misp_url: str = ""
    misp_api_key: str = field(default="", repr=False)
    misp_verify_ssl: bool = True
    mock_misp_path: Path = ROOT / "var" / "mock_misp.json"
    web3_provider_url: str = "http://127.0.0.1:8545"
    deployment_file: Path = ROOT / "blockchain" / "deployments" / "localhost.json"
    org_private_keys: dict[str, str] = field(default_factory=dict, repr=False)


def _path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def load_settings(env_file: Path | None = None) -> Settings:
    """Fusionne .env et l'environnement (l'environnement est prioritaire)."""
    env = {k: v or "" for k, v in dotenv_values(env_file or ROOT / ".env").items()}
    env.update(os.environ)

    def get(name: str, default: str = "") -> str:
        return env.get(name, "").strip() or default

    api_keys = {org: get(f"ORG_{org}_API_KEY") for org in ORG_IDS}
    if any(key in PLACEHOLDERS for key in api_keys.values()):
        raise ConfigError("Clés d'API des organisations absentes : lancer « python scripts/init_env.py ».")
    if len(set(api_keys.values())) != len(ORG_IDS):
        raise ConfigError("Les clés d'API des trois organisations doivent être différentes.")

    mode = get("MISP_MODE", "mock").lower()
    if mode not in ("mock", "real"):
        raise ConfigError("MISP_MODE doit valoir « mock » ou « real ».")
    misp_key = get("MISP_API_KEY")
    if mode == "real" and (misp_key in PLACEHOLDERS or not get("MISP_URL")):
        raise ConfigError("MISP_MODE=real exige MISP_URL et MISP_API_KEY dans .env.")

    database = _path(get("DATABASE_PATH", "var/cti.sqlite3"))
    return Settings(
        org_api_keys=api_keys,
        database_path=database,
        misp_mode=mode,
        misp_url=get("MISP_URL"),
        misp_api_key=misp_key,
        misp_verify_ssl=get("MISP_VERIFY_SSL", "true").lower() not in ("false", "0", "no"),
        mock_misp_path=database.parent / "mock_misp.json",
        web3_provider_url=get("WEB3_PROVIDER_URL", "http://127.0.0.1:8545"),
        deployment_file=_path(get("CONTRACT_DEPLOYMENT_FILE", "blockchain/deployments/localhost.json")),
        org_private_keys={o: get(f"ORG_{o}_PRIVATE_KEY") for o in ORG_IDS if get(f"ORG_{o}_PRIVATE_KEY")},
    )
