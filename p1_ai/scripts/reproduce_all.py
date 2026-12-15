"""Run the complete P1 pipeline in order (data -> models -> selection -> benchmark -> tests).

    python scripts/reproduce_all.py                 # everything (several hours on CPU with SecureBERT)
    python scripts/reproduce_all.py --skip-transformer --skip-download
"""
from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(args: list[str]) -> None:
    print("\n>>>", " ".join(args), flush=True)
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-download", action="store_true")
    ap.add_argument("--skip-transformer", action="store_true")
    a = ap.parse_args()
    if not a.skip_download:
        run(["scripts/download_attack.py", "--securebert"])
        run(["scripts/fetch_cisa_advisories.py"])
    run(["scripts/build_dataset.py"])
    run(["scripts/train_ml.py"])
    run(["scripts/train_dl.py"])
    if not a.skip_transformer:
        run(["scripts/train_transformer.py"])
    run(["scripts/train_mitre.py"])
    run(["scripts/train_ensemble.py"])
    run(["scripts/export_schema.py"])
    run(["scripts/run_benchmark.py"])
    run(["-m", "pytest", "-q", "tests"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
