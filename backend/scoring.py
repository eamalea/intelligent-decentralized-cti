"""Score de fiabilité explicable : S = 0,30 R + 0,30 Q + 0,40 V (chaque composante sur 100).

* R : réputation de l'émetteur. Après soumission, c'est la valeur figée par le contrat au moment
  du dépôt ; la récompense obtenue grâce aux votes ne compte donc pas une seconde fois dans S.
* Q : qualité du rapport, somme de critères vérifiables moins une pénalité par incohérence.
* V : résultat des votes. Un vote favorable vaut 100, défavorable 0, non exprimé 50 (neutre).

Les votes pèsent le plus : ce sont les seuls avis humains indépendants de l'émetteur.
Ce score n'est pas une probabilité de véracité.
"""
from __future__ import annotations

WEIGHTS = {"R": 0.30, "Q": 0.30, "V": 0.40}
NEUTRAL = 50.0
PENALTY = 5
MAX_PENALTY = 20
FULL_TEXT_LENGTH = 200
NOTE = "Indicateur d'aide à la décision : ce score n'est pas une probabilité de véracité."


def quality(report: dict) -> tuple[float, list[dict]]:
    analysis = report["analysis"]
    usable = [i for i in analysis["iocs"] if not i["suspected_false_positive"]]
    ioc_confidence = sum(i["confidence"] for i in usable) / len(usable) if usable else 0.0
    best_technique = max((m["confidence"] for m in analysis["mitre"]), default=0.0)
    provenance = 10 * bool(report["source"]) + 10 * bool(report["source_url"]) + 5 * bool(report["published_at"])
    problems = analysis["inconsistencies"]
    factors = [
        ("Provenance (source 10, lien 10, date 5)", provenance, 25),
        ("Texte suffisamment détaillé", 20 * min(1.0, len(report["text"]) / FULL_TEXT_LENGTH), 20),
        (f"Confiance moyenne des {len(usable)} IOC exploitables", 25 * ioc_confidence, 25),
        ("Meilleure technique MITRE justifiée", 15 * best_technique, 15),
        ("Confiance de la classification" + (" (réduite : incertaine)" if analysis["uncertain"] else ""),
         15 * analysis["confidence"] * (0.5 if analysis["uncertain"] else 1.0), 15),
    ]
    rows = [{"label": label, "points": round(points, 1), "max": maximum} for label, points, maximum in factors]
    if problems:
        rows.append({"label": f"{len(problems)} incohérence(s) détectée(s)",
                     "points": -float(min(MAX_PENALTY, PENALTY * len(problems))), "max": 0})
    return max(0.0, min(100.0, sum(r["points"] for r in rows))), rows


def votes_value(chain: dict | None) -> tuple[float, list[dict]]:
    if not chain:
        return NEUTRAL, [{"label": "Rapport non soumis : valeur neutre", "points": NEUTRAL, "max": 100}]
    share = 100 / chain["eligible_votes"]
    rows = []
    for vote in chain["votes"]:
        label, ratio = (("n'a pas voté (neutre)", 0.5) if not vote["voted"]
                        else ("favorable", 1.0) if vote["approve"] else ("défavorable", 0.0))
        rows.append({"label": f"Organisation {vote['organization']} : {label}", "points": round(share * ratio, 1),
                     "max": round(share, 1)})
    return sum(r["points"] for r in rows), rows


def reliability(report: dict, chain: dict | None, current_reputation: float | None) -> dict:
    if chain:
        r_value, r_label = float(chain["submitter_reputation"]), "Réputation figée à la soumission"
    elif current_reputation is not None:
        r_value, r_label = float(current_reputation), "Réputation actuelle"
    else:
        r_value, r_label = NEUTRAL, "Réputation neutre (chaîne indisponible)"
    q_value, q_rows = quality(report)
    v_value, v_rows = votes_value(chain)
    parts = [
        ("R", f"Réputation de l'organisation {report['owner']}", r_value,
         [{"label": r_label, "points": r_value, "max": 100}]),
        ("Q", "Qualité du rapport", q_value, q_rows),
        ("V", "Votes des validateurs", v_value, v_rows),
    ]
    components = [{"symbol": s, "label": label, "value": round(value, 1), "weight": WEIGHTS[s],
                   "contribution": round(WEIGHTS[s] * value, 2), "factors": rows} for s, label, value, rows in parts]
    r, q, v = (c["value"] for c in components)
    score = round(sum(WEIGHTS[c["symbol"]] * c["value"] for c in components), 1)
    return {"score": score, "formula": f"S = 0,30 × {r:g} + 0,30 × {q:g} + 0,40 × {v:g} = {score:g}".replace(".", ","),
            "provisional": chain is None or chain["status"] == "PENDING", "components": components, "note": NOTE}
