"""MITRE mapping evaluation: Precision@K, Recall@K, F1@K, MRR (exact & parent level)."""
from __future__ import annotations

import time

import numpy as np


def _parent(t: str) -> str:
    return t.split(".")[0]


def ranking_metrics(ranked: list[str], gold: set[str], ks=(1, 3, 5, 10)) -> dict:
    out = {}
    for k in ks:
        top = ranked[:k]
        hits = sum(1 for t in top if t in gold)
        p = hits / k
        r = hits / len(gold) if gold else 0.0
        out[f"P@{k}"] = p
        out[f"R@{k}"] = r
        out[f"F1@{k}"] = 2 * p * r / (p + r) if p + r else 0.0
    rr = 0.0
    for i, t in enumerate(ranked):
        if t in gold:
            rr = 1.0 / (i + 1)
            break
    out["RR"] = rr
    return out


def dedupe_parent(ranked: list[str]) -> list[str]:
    seen, out = set(), []
    for t in ranked:
        p = _parent(t)
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def evaluate_mapper(mapper, docs: list[dict], text_field: str = "report_text", ks=(1, 3, 5, 10)) -> dict:
    agg = {"exact": [], "parent": []}
    t0 = time.perf_counter()
    n = 0
    for d in docs:
        gold = set(d.get("mitre_techniques") or [])
        if not gold:
            continue
        n += 1
        ranked = [t for t, _ in mapper.rank(d[text_field], k=max(ks) * 3)]
        agg["exact"].append(ranking_metrics(ranked, gold, ks))
        agg["parent"].append(ranking_metrics(dedupe_parent(ranked), {_parent(g) for g in gold}, ks))
    dt = time.perf_counter() - t0
    res = {"n_docs": n, "seconds_per_doc": dt / max(1, n)}
    for lvl, rows in agg.items():
        if rows:
            res[lvl] = {k: float(np.mean([r[k] for r in rows])) for k in rows[0]}
            res[lvl]["MRR"] = res[lvl].pop("RR")
    return res
