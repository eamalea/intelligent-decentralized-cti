"""Download the official MITRE ATT&CK STIX 2.1 bundles (pinned version) and the
SecureBERT weights used by P1.

    python scripts/download_attack.py                 # ATT&CK 20.1 (enterprise, mobile, ics)
    python scripts/download_attack.py --securebert    # + SecureBERT (≈500 MB)

Downloads are resumable (HTTP Range) and their SHA-256 is printed so that
results can be tied to exact inputs.
"""
from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ATTACK_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/{d}-attack/{d}-attack-{v}.json"
LICENSE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/LICENSE.txt"
SECUREBERT_REV = "3a47918dd874e5c769efd152b51c5756a953fb67"
# published LFS SHA-256 of pytorch_model.bin at SECUREBERT_REV (Hugging Face API)
SECUREBERT_WEIGHTS_SHA256 = "e0b5108e88957e7524dd1eb3dc4ed772275c2df7362840903df8cdb7750bb238"
SECUREBERT_FILES = ["config.json", "merges.txt", "vocab.json", "tokenizer.json", "tokenizer_config.json",
                    "special_tokens_map.json", "README.md", "pytorch_model.bin"]
UA = {"User-Agent": "cti-p1-downloader/1.0"}


def fetch(url: str, dest: Path) -> str:
    dest.parent.mkdir(parents=True, exist_ok=True)
    have = dest.stat().st_size if dest.exists() else 0
    req = urllib.request.Request(url, headers=dict(UA, **({"Range": f"bytes={have}-"} if have else {})))
    try:
        with urllib.request.urlopen(req, timeout=120) as r, dest.open("ab" if have else "wb") as fh:  # noqa: S310
            if have and r.status != 206:
                fh.seek(0)
                fh.truncate()
            while chunk := r.read(1 << 20):
                fh.write(chunk)
    except urllib.error.HTTPError as exc:
        if exc.code != 416:  # 416 = already complete
            raise
    h = hashlib.sha256(dest.read_bytes()).hexdigest()
    print(f"{dest.name}: {dest.stat().st_size} bytes sha256={h}")
    return h


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default="20.1")
    ap.add_argument("--securebert", action="store_true")
    args = ap.parse_args()
    mdir = ROOT / "data/raw/mitre"
    for d in ("enterprise", "mobile", "ics"):
        fetch(ATTACK_URL.format(d=d, v=args.version), mdir / f"{d}-attack-{args.version}.json")
    fetch(LICENSE_URL, mdir / "LICENSE.txt")
    if args.securebert:
        sdir = ROOT / "models/pretrained/SecureBERT"
        for f in SECUREBERT_FILES:
            h = fetch(f"https://huggingface.co/ehsanaghaei/SecureBERT/resolve/{SECUREBERT_REV}/{f}", sdir / f)
            if f == "pytorch_model.bin" and h != SECUREBERT_WEIGHTS_SHA256:
                (sdir / f).rename(sdir / (f + ".corrupt"))
                print("ERROR: pytorch_model.bin SHA-256 mismatch (renamed to .corrupt); re-run to download again")
                return 1
        (sdir / "REVISION").write_text(SECUREBERT_REV)
    return 0


if __name__ == "__main__":
    sys.exit(main())
