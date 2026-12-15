"""Command-line inference: analyse a report file (or stdin) and print the P1 JSON.

    python scripts/analyze.py path/to/report.txt [--report-id r-1] [--no-explanations]
    type report.txt | python scripts/analyze.py -
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from cti_ai.api import CTIAnalyzer, ModelNotAvailableError  # noqa: E402
from cti_ai.security import InvalidInputError, safe_read_text_file  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("path", help="report file (.txt/.md/.json/.html...) or '-' for stdin")
    ap.add_argument("--report-id")
    ap.add_argument("--no-explanations", action="store_true")
    ap.add_argument("--hide-false-positives", action="store_true")
    args = ap.parse_args()
    try:
        text = sys.stdin.read() if args.path == "-" else safe_read_text_file(args.path)
        res = CTIAnalyzer().analyze(text, report_id=args.report_id, source=None if args.path == "-" else Path(args.path).name,
                                    include_explanations=not args.no_explanations,
                                    include_suspected_false_positives=not args.hide_false_positives)
    except (InvalidInputError, ModelNotAvailableError) as exc:
        print(json.dumps({"error": type(exc).__name__, "detail": str(exc)}), file=sys.stderr)
        return 2
    sys.stdout.reconfigure(encoding="utf-8")
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
