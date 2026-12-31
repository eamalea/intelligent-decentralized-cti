"""Corrélation explicable entre rapports.

Score = 0,60 IOC + 0,20 MITRE + 0,15 texte + 0,05 temps. Deux rapports sont signalés comme
« potentiellement liés » si un IOC exploitable est commun, ou si le score atteint ``THRESHOLD``.
Un lien n'est jamais la preuve d'une même campagne.
"""
from __future__ import annotations

from datetime import date

from sklearn.feature_extraction.text import TfidfVectorizer

WEIGHTS = {"ioc": 0.60, "mitre": 0.20, "text": 0.15, "time": 0.05}
THRESHOLD = 0.20
TIME_WINDOW_DAYS = 90


def ioc_keys(report: dict) -> dict[tuple[str, str], str]:
    """IOC exploitables, plus l'hôte de chaque URL : http://x.example/a et x.example se rejoignent."""
    keys: dict[tuple[str, str], str] = {}
    for ioc in report["analysis"]["iocs"]:
        if ioc["suspected_false_positive"]:
            continue
        keys[(ioc["type"], ioc["value"])] = "IOC identique"
        # Un hébergeur mutualisé (pastebin, amazonaws...) ne relie pas deux campagnes.
        shared_host = {"host_shared_hosting_service", "host_common_benign_domain"} & set(ioc["flags"])
        host = ioc.get("attributes", {}).get("host")
        if ioc["type"] == "url" and host and not shared_host:
            kind = "ipv4" if ioc["attributes"].get("host_type") == "ipv4" else "domain"
            host = host.lower().removeprefix("www.")
            keys.setdefault((kind, host), "hôte d'une URL")
    return keys


def jaccard(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a | b else 0.0


def days_between(a: str | None, b: str | None) -> int | None:
    return abs((date.fromisoformat(a) - date.fromisoformat(b)).days) if a and b else None


def text_similarities(target: str, others: list[str], background: list[str] = ()) -> list[float]:
    """Cosinus TF-IDF. ``background`` stabilise les poids IDF quand la base contient peu de rapports."""
    if not others:
        return []
    vectorizer = TfidfVectorizer(stop_words="english", sublinear_tf=True, ngram_range=(1, 2), max_features=50_000)
    vectorizer.fit([target, *others, *background])
    row = vectorizer.transform([target])
    return (vectorizer.transform(others) @ row.T).toarray().ravel().tolist()


def compare(a: dict, b: dict, text_similarity: float) -> dict:
    keys_a, keys_b = ioc_keys(a), ioc_keys(b)
    shared = sorted(set(keys_a) & set(keys_b))
    tech_a = {m["technique_id"] for m in a["analysis"]["mitre"]}
    tech_b = {m["technique_id"] for m in b["analysis"]["mitre"]}
    days = days_between(a.get("published_at"), b.get("published_at"))
    parts = {
        "ioc": min(1.0, 0.7 + 0.1 * len(shared)) if shared else 0.0,
        "mitre": jaccard(tech_a, tech_b),
        "text": text_similarity,
        "time": max(0.0, 1 - days / TIME_WINDOW_DAYS) if days is not None else 0.0,
    }
    score = sum(WEIGHTS[k] * v for k, v in parts.items())
    linked = bool(shared) or score >= THRESHOLD
    reasons = []
    if shared:
        reasons.append(f"{len(shared)} indicateur(s) commun(s) : " + ", ".join(v for _, v in shared[:3]))
    if tech_a & tech_b:
        reasons.append("techniques communes : " + ", ".join(sorted(tech_a & tech_b)))
    reasons.append(f"similarité textuelle {text_similarity:.2f}".replace(".", ","))
    if days is not None:
        reasons.append(f"{days} jour(s) d'écart")
    return {
        "report_id": b["report_id"], "title": b["title"], "owner": b["owner"],
        "category": b["analysis"]["category"], "score": round(score, 3), "linked": linked,
        "shared_iocs": [{"type": t, "value": v} for t, v in shared],
        "shared_techniques": sorted(tech_a & tech_b), "text_similarity": round(text_similarity, 3),
        "days_apart": days, "same_category": a["analysis"]["category"] == b["analysis"]["category"],
        "explanation": ("Lien potentiel" if linked else "Lien faible") + " — " + " ; ".join(reasons) + ".",
    }


def correlate(report: dict, others: list[dict], background: list[str] = ()) -> list[dict]:
    similarities = text_similarities(report["text"], [o["text"] for o in others], background)
    rows = [compare(report, other, sim) for other, sim in zip(others, similarities)]
    return sorted(rows, key=lambda r: (-r["linked"], -r["score"], r["report_id"]))
