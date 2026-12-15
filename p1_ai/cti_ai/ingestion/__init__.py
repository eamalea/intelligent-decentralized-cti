"""CTI data ingestion: safe loading of report files and JSONL corpora.

Network collection is done by the offline scripts (``scripts/download_attack.py``,
``scripts/fetch_cisa_advisories.py``); at runtime P1 only reads local files.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

from ..security import InvalidInputError, safe_read_text_file


def load_report_file(path: str | Path, base_dir: str | Path | None = None) -> dict:
    """Load one report (.txt/.md/.html/.log -> text; .json -> object with a 'report_text' or 'text' field)."""
    p = Path(path)
    raw = safe_read_text_file(p, base_dir=base_dir)
    if p.suffix.lower() == ".json":
        obj = json.loads(raw)
        text = obj.get("report_text") or obj.get("text")
        if not isinstance(text, str):
            raise InvalidInputError("JSON report must contain a 'report_text' or 'text' string")
        return {"report_id": obj.get("report_id"), "report_text": text, "source": obj.get("source", p.name)}
    return {"report_id": None, "report_text": raw, "source": p.name}


def iter_jsonl(path: str | Path, base_dir: str | Path | None = None) -> Iterator[dict]:
    """Iterate over a JSONL corpus (each line must contain 'report_text')."""
    for n, line in enumerate(safe_read_text_file(path, base_dir=base_dir).splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        if not isinstance(rec.get("report_text"), str):
            raise InvalidInputError(f"line {n}: missing 'report_text'")
        yield rec
