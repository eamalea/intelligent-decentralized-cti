"""Déroule le scénario A/B/C complet contre les services lancés, en une commande.

    python scripts/demo.py

Prérequis : nœud Hardhat, contrat déployé et API démarrés. S'arrête à la première étape inattendue.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dotenv import dotenv_values  # noqa: E402

from frontend.api_client import ApiClient, ApiError  # noqa: E402

CONFIG = {**dotenv_values(ROOT / ".env"), **os.environ}
URL = CONFIG.get("API_URL") or "http://127.0.0.1:8000"
API = {org: ApiClient(URL, CONFIG.get(f"ORG_{org}_API_KEY") or "") for org in "ABC"}


def step(number: int, title: str, *lines: str) -> None:
    print(f"\n[{number:>2}] {title}")
    for line in lines:
        print(f"     {line}")


def refused(call) -> str:
    try:
        call()
    except ApiError as exc:
        return f"refusé ({exc.status}) : {exc.message}"
    raise SystemExit("ÉCHEC : une opération interdite a été acceptée.")


def load(name: str) -> dict:
    return json.loads((ROOT / "data" / "demo" / name).read_text("utf-8"))


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    a, b, c = API["A"], API["B"], API["C"]
    health = a.get("/health")
    if not health["blockchain"]["available"] or not health["misp"]["available"]:
        raise SystemExit(f"Services incomplets : {json.dumps(health, ensure_ascii=False)}")
    print(f"Services prêts · MISP : {health['misp']['mode']} · contrat : {health['blockchain']['contract']}")

    report = a.post("/api/v1/reports/analyze", load("01_phishing_banque.json"))
    rid, analysis = report["report_id"], report["analysis"]
    path = f"/api/v1/reports/{rid}"
    step(1, f"L'organisation A importe {rid}", report["title"])
    step(2, "Extraction et normalisation des IOC",
         *[f"{i['type']:<7}{i['value']}  (vu {i['count']} fois{', à vérifier' if i['suspected_false_positive'] else ''})"
           for i in analysis["iocs"]])
    step(3, "Contrôle des doublons et des incohérences",
         "réimport du même texte : " + refused(lambda: b.post("/api/v1/reports", load("01_phishing_banque.json"))),
         *[f"{p['ioc']} : {p['message']}" for p in analysis["inconsistencies"]])
    step(4, "Classification", f"{analysis['category']} (confiance {min(analysis['confidence'], 0.999):.1%})")
    step(5, "Techniques MITRE ATT&CK",
         *[f"{m['technique_id']:<10}{m['technique_name']} : « {m['evidence'][0]['text'][:70]}... »" for m in analysis["mitre"]])
    event = a.post(f"{path}/misp")
    step(6, "Événement MISP", f"n° {event['event_id']}, {len(event['attributes'])} attributs, {len(event['tags'])} tags")
    status = a.post(f"{path}/submit")
    step(7, "Soumission de l'empreinte sur Ethereum", f"SHA-256 {status['chain']['report_hash']}",
         f"score provisoire {status['reliability']['score']}")
    self_vote = refused(lambda: a.post(f"{path}/vote", {"approve": True}))
    b.post(f"{path}/vote", {"approve": True, "comment": "Domaine observé dans nos journaux."})
    double = refused(lambda: b.post(f"{path}/vote", {"approve": True}))
    status = c.post(f"{path}/vote", {"approve": True, "comment": "Indicateurs cohérents."})
    step(8, "Votes", f"A vote sur son rapport : {self_vote}", "B approuve", f"B vote une seconde fois : {double}", "C approuve")
    step(9, "Décision du contrat", status["status"])
    reputations = {o["id"]: o["reputation"] for o in a.get("/api/v1/organizations")}
    step(10, "Score et réputation", status["reliability"]["formula"], f"réputations : {reputations}")
    intact = a.post(f"{path}/verify")
    altered = a.post(f"{path}/verify", {"text": report["text"].replace("finance", "human resources")})
    step(11, "Intégrité", f"copies enregistrées intactes : {intact['intact']}", f"version modifiée acceptée : {altered['intact']}")
    second = b.post("/api/v1/reports/analyze", load("02_phishing_correle.json"))
    link = b.get(f"/api/v1/reports/{second['report_id']}/correlations")[0]
    step(12, f"B importe {second['report_id']}, corrélé à {link['report_id']}", link["explanation"])
    expected = (status["status"] == "VALIDATED" and intact["intact"] and not altered["intact"]
                and any(s["value"] == "portal.secure-invoice.example" for s in link["shared_iocs"]))
    if not expected:
        raise SystemExit("\nÉCHEC : un résultat attendu manque.")
    print("\nScénario complet réussi.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except ApiError as error:
        hint = " Lancer « python scripts/reset_demo.py » pour repartir de zéro." if error.status == 409 else ""
        sys.exit(f"\nÉCHEC : {error.message}{hint}")
