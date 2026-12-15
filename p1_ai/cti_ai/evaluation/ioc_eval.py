"""IOC extraction evaluation (precision / recall / F1 / exact match, per type)."""
from __future__ import annotations

from collections import defaultdict

from ..ioc.extractor import IOC_TYPES, IOCExtractor
from ..ioc.patterns import refang_ioc
from ..ioc.validators import validate_domain, validate_ipv4, validate_url
from ..preprocessing.text_cleaning import refang


def normalize_gold(typ: str, value: str) -> str | None:
    """Normalise a gold indicator with the *same* canonical form as the extractor."""
    v = refang_ioc(value.strip())
    if typ in ("md5", "sha256"):
        return v.lower()
    if typ == "ipv4":
        r = validate_ipv4(v)
        return r.value if r.valid else None
    if typ == "domain":
        r = validate_domain(v)
        return r.value if r.valid else v.lower().rstrip(".")
    if typ == "url":
        schemeless = "://" not in v
        r = validate_url(v, schemeless=schemeless)
        return r.value if r.valid else v
    return v


def gold_in_text(typ: str, value: str, text_refanged_lower: str) -> bool:
    v = value.lower()
    if typ == "url":
        v = v.split("://", 1)[-1].rstrip("/")
    return v in text_refanged_lower


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f, 4), "tp": tp, "fp": fp, "fn": fn}


def evaluate_ioc_extraction(docs: list[dict], extractor: IOCExtractor | None = None,
                            filter_suspected_fp: bool = True, restrict_gold_to_text: bool = False) -> dict:
    """``docs`` need ``report_text`` and ``extracted_iocs`` (gold list of {type,value})."""
    extractor = extractor or IOCExtractor()
    counts = {t: [0, 0, 0] for t in IOC_TYPES}
    exact, n_docs = 0, 0
    errors: list[dict] = []
    gold_not_in_text = 0
    for d in docs:
        text = d["report_text"]
        text_ref = refang(text).lower()
        gold: set[tuple[str, str]] = set()
        for g in d.get("extracted_iocs", []):
            if g["type"] not in IOC_TYPES:
                continue
            nv = normalize_gold(g["type"], g["value"])
            if nv is None:
                continue
            if restrict_gold_to_text and not gold_in_text(g["type"], nv, text_ref):
                gold_not_in_text += 1
                continue
            gold.add((g["type"], nv))
        res = extractor.extract(text, d.get("report_id", ""))
        pred = {(i.type, i.value) for i in res.iocs if not (filter_suspected_fp and i.suspected_false_positive)}
        n_docs += 1
        exact += int(pred == gold)
        per_doc = defaultdict(lambda: [0, 0, 0])
        for t in IOC_TYPES:
            g_t = {x for x in gold if x[0] == t}
            p_t = {x for x in pred if x[0] == t}
            tp, fp, fn = len(g_t & p_t), len(p_t - g_t), len(g_t - p_t)
            counts[t][0] += tp
            counts[t][1] += fp
            counts[t][2] += fn
            per_doc[t] = [tp, fp, fn]
        if pred != gold and len(errors) < 200:
            errors.append({"report_id": d.get("report_id"),
                           "false_positives": sorted(pred - gold)[:20],
                           "false_negatives": sorted(gold - pred)[:20]})
    total = [sum(c[i] for c in counts.values()) for i in range(3)]
    return {
        "n_docs": n_docs,
        "filter_suspected_false_positives": filter_suspected_fp,
        "restrict_gold_to_text": restrict_gold_to_text,
        "gold_iocs_dropped_not_in_text": gold_not_in_text,
        "micro": _prf(*total),
        "macro_f1_over_types": round(sum(_prf(*counts[t])["f1"] for t in IOC_TYPES if sum(counts[t])) /
                                     max(1, sum(1 for t in IOC_TYPES if sum(counts[t]))), 4),
        "per_type": {t: _prf(*counts[t]) for t in IOC_TYPES},
        "exact_match_rate": round(exact / n_docs, 4) if n_docs else 0.0,
        "errors_sample": errors,
    }
