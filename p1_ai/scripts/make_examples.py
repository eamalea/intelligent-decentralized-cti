"""Record real P1 outputs as integration fixtures for P2 / P4 (p1_ai/examples/).

    python scripts/make_examples.py

Each example = <name>.report.txt (input) + <name>.result.json (output of the
trained pipeline). Inputs: one synthetic demo report (written for P1, marked as
such) and two real CISA advisories (public domain).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.api import CTIAnalyzer  # noqa: E402

DEMO = """[SYNTHETIC DEMO REPORT - written for P1 integration tests, not real threat intelligence]
The threat actor gained initial access through spearphishing emails with a malicious attachment; victims who
enabled macros executed a PowerShell loader. The loader beaconed to hxxps://update-check[.]net/api/v2/ping and to
45.137.21[.]9 over HTTPS for command and control. The operators used Mimikatz to dump credentials from LSASS memory
and moved laterally with PsExec and RDP. Before encryption, they deleted volume shadow copies with vssadmin and
exfiltrated data to MEGA using rclone. Files were then encrypted and a ransom note demanding payment was dropped.
Payload SHA256: 9f2c3a1b7d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4
Dropper MD5: 5d41402abc4b2a76b9719d911017c592
Internal host 10.0.0.5 was also used for staging.
"""


def main() -> int:
    out = ROOT / "examples"
    out.mkdir(exist_ok=True)
    cisa = {json.loads(l)["report_id"]: json.loads(l)
            for l in (ROOT / "data/splits/external_test_cisa.jsonl").read_text("utf-8").splitlines() if l.strip()}
    inputs = {
        "demo_ransomware_synthetic": (DEMO, "demo-001", "synthetic demo"),
        "cisa_aa23_352a_play_ransomware": (cisa["cisa-aa23-352a"]["report_text"], "cisa-aa23-352a",
                                           cisa["cisa-aa23-352a"]["provenance"]["url"]),
        "cisa_aa23_201a_citrix_exploitation": (cisa["cisa-aa23-201a"]["report_text"], "cisa-aa23-201a",
                                               cisa["cisa-aa23-201a"]["provenance"]["url"]),
    }
    an = CTIAnalyzer()
    for name, (text, rid, src) in inputs.items():
        res = an.analyze(text, report_id=rid, source=src)
        (out / f"{name}.report.txt").write_text(text, "utf-8")
        (out / f"{name}.result.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), "utf-8")
        print(name, res["predicted_category"], len(res["extracted_iocs"]), "iocs", len(res["mitre_suggestions"]), "techniques")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
