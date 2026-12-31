"""Fixtures partagées : vrai nœud Hardhat, faux analyseur pour les tests unitaires, API complète."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.config import Settings  # noqa: E402

KEYS = {"A": "test-key-a", "B": "test-key-b", "C": "test-key-c"}
HARDHAT = ROOT / "blockchain" / "node_modules" / "hardhat" / "internal" / "cli" / "cli.js"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_port(port: int, process: subprocess.Popen, timeout: float = 60) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"processus arrêté (code {process.returncode})")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return
        except OSError:
            time.sleep(0.3)
    raise TimeoutError(f"port {port} toujours fermé")


class HardhatNode:
    def __init__(self, deployment_file: Path) -> None:
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.deployment_file = deployment_file
        self.process: subprocess.Popen | None = None

    def start(self) -> None:
        self.process = subprocess.Popen(["node", str(HARDHAT), "node", "--hostname", "127.0.0.1", "--port", str(self.port)],
                                        cwd=ROOT / "blockchain", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_for_port(self.port, self.process)

    def deploy(self) -> None:
        env = os.environ | {"WEB3_PROVIDER_URL": self.url, "DEPLOYMENT_FILE": str(self.deployment_file)}
        subprocess.run(["node", str(HARDHAT), "run", "scripts/deploy.js", "--network", "localhost"],
                       cwd=ROOT / "blockchain", env=env, check=True, capture_output=True, timeout=180)

    def stop(self) -> None:
        if self.process:
            self.process.terminate()
            self.process.wait(timeout=15)
            self.process = None

    def increase_time(self, seconds: int) -> None:
        from web3 import Web3

        provider = Web3.HTTPProvider(self.url)
        provider.make_request("evm_increaseTime", [seconds])
        provider.make_request("evm_mine", [])


@pytest.fixture
def make_node(tmp_path):
    """Nœud jetable, pour les tests qui l'arrêtent ou avancent son horloge."""
    if not shutil.which("node") or not HARDHAT.exists():
        pytest.skip("Hardhat absent : lancer « npm ci » dans blockchain/")
    node = HardhatNode(tmp_path / "deployment.json")
    node.start()
    node.deploy()
    yield node
    node.stop()


@pytest.fixture(scope="session")
def shared_node(tmp_path_factory):
    if not shutil.which("node") or not HARDHAT.exists():
        pytest.skip("Hardhat absent : lancer « npm ci » dans blockchain/")
    node = HardhatNode(tmp_path_factory.mktemp("chain") / "deployment.json")
    node.start()
    yield node
    node.stop()


@pytest.fixture
def chain_node(shared_node):
    """Même nœud, mais contrat neuf pour chaque test (réputations remises à 50)."""
    shared_node.deploy()
    return shared_node


@pytest.fixture(scope="session")
def analyzer():
    """Vrai pipeline IA, chargé une seule fois."""
    from backend.analysis import CTIAnalyzer

    return CTIAnalyzer()


def make_settings(tmp_path: Path, node: HardhatNode | None = None) -> Settings:
    return Settings(org_api_keys=KEYS, database_path=tmp_path / "cti.sqlite3", mock_misp_path=tmp_path / "misp.json",
                    web3_provider_url=node.url if node else "http://127.0.0.1:9",
                    deployment_file=node.deployment_file if node else tmp_path / "absent.json")


@pytest.fixture
def demo_reports() -> list[dict]:
    return [json.loads(p.read_text("utf-8")) for p in sorted((ROOT / "data" / "demo").glob("*.json"))]


class Api:
    """Client HTTP de test : ``api("A").post(...)`` agit au nom de l'organisation A."""

    def __init__(self, client) -> None:
        self.client = client

    def __call__(self, org: str):
        self.headers = {"X-API-Key": KEYS[org]}
        return self

    def post(self, path: str, body: dict | None = None):
        return self.client.post(f"/api/v1{path}", json=body, headers=self.headers)

    def get(self, path: str):
        return self.client.get(f"/api/v1{path}", headers=self.headers)


@pytest.fixture
def make_api(analyzer, tmp_path):
    """Construit une API complète ; ``node=None`` simule une chaîne indisponible."""
    from fastapi.testclient import TestClient

    from backend.main import create_app
    from backend.service import CtiService

    opened = []

    def factory(node=None, **overrides) -> Api:
        service = CtiService(make_settings(tmp_path, node), analyzer=analyzer, **overrides)
        client = TestClient(create_app(service), raise_server_exceptions=False)
        client.__enter__()
        opened.append((client, service))
        api = Api(client)
        api.service = service
        return api

    yield factory
    for client, service in opened:
        client.__exit__(None, None, None)
        service.storage.close()


@pytest.fixture
def api(make_api, chain_node):
    return make_api(chain_node)
