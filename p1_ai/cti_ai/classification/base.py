"""Common interface for every category classifier and dataset helpers."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Protocol

import numpy as np

from ..labels import CATEGORIES, LABEL2ID


class TextClassifier(Protocol):
    name: str

    def predict_proba(self, texts: list[str]) -> np.ndarray:  # (n, 4) in CATEGORIES order
        ...


def load_split(path: Path) -> tuple[list[str], np.ndarray, list[str], list[dict]]:
    rows = [json.loads(l) for l in Path(path).read_text("utf-8").splitlines() if l.strip()]
    rows = [r for r in rows if r.get("threat_category") in CATEGORIES]
    texts = [r["report_text"] for r in rows]
    y = np.array([LABEL2ID[r["threat_category"]] for r in rows])
    groups = [r.get("group_id", r["report_id"]) for r in rows]
    return texts, y, groups, rows


def model_size_bytes(path: Path) -> int:
    path = Path(path)
    if path.is_dir():
        return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())
    return path.stat().st_size if path.exists() else 0
