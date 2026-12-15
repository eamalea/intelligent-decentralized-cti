import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.config import get_settings  # noqa: E402

SAMPLE_REPORT = """Executive summary. The threat actor gained initial access through spearphishing emails with a
malicious attachment; victims who enabled macros executed a PowerShell loader. The loader beaconed to
hxxps://update-check[.]net/api/v2/ping and to 45.137.21[.]9 over HTTPS for command and control.
The operators used Mimikatz to dump credentials from LSASS memory and moved laterally with PsExec and RDP.
Before encryption, they deleted volume shadow copies with vssadmin and exfiltrated data to MEGA using rclone.
Files were then encrypted and a ransom note demanding payment in Bitcoin was dropped on every host.
Payload SHA256: 9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4
Dropper MD5: 5d41402abc4b2a76b9719d911017c592
"""


@pytest.fixture(scope="session")
def settings():
    return get_settings()


@pytest.fixture(scope="session")
def models_available(settings):
    return (settings.models_dir / "selected_classifier.json").exists()


@pytest.fixture(scope="session")
def kb_available(settings):
    return (settings.data_dir / f"processed/attack_kb_v{settings.attack_version}.json").exists()


def read_jsonl(p: Path) -> list[dict]:
    return [json.loads(l) for l in p.read_text("utf-8").splitlines() if l.strip()]
