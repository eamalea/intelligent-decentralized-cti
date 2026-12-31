"""Interface Streamlit de la plateforme CTI.

    streamlit run frontend/app.py
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st
from dotenv import dotenv_values

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from frontend.api_client import ApiClient, ApiError  # noqa: E402

CONFIG = {**dotenv_values(ROOT / ".env"), **os.environ}
API_URL = CONFIG.get("API_URL") or "http://127.0.0.1:8000"
DEMO = (CONFIG.get("DEMO_MODE") or "false").lower() == "true"

STATUS = {
    "IMPORTED": ("Importé", "gray"), "ANALYZED": ("Analysé", "blue"), "PENDING": ("En attente de votes", "orange"),
    "VALIDATED": ("Validé", "green"), "REJECTED": ("Rejeté", "red"), "DISPUTED": ("Désaccord", "violet"),
    "INCOMPLETE": ("Vote incomplet", "gray"),
}
CATEGORY = {"phishing": "Phishing", "ransomware": "Ransomware", "malware": "Malware",
            "vulnerability_exploitation": "Exploitation de vulnérabilité", "uncertain": "Incertain"}
REASONS = {"REPORT_VALIDATED": "Rapport validé", "REPORT_REJECTED": "Rapport rejeté",
           "VOTE_CONSENSUS": "Vote conforme à la décision", "VOTE_MISSED": "Vote manquant"}
EVENTS = {"ReportSubmitted": "Soumission", "VoteCast": "Vote", "ReportFinalized": "Décision"}
MITRE_STATUS = {"confirmed": "Corroborée", "suggested": "Suggérée"}

st.set_page_config(page_title="Plateforme CTI", page_icon=":material/shield:", layout="wide")


# ------------------------------------------------------------------- utilitaires
def when(value: int | str | None) -> str:
    if not value:
        return "-"
    moment = datetime.fromtimestamp(value) if isinstance(value, int) else datetime.fromisoformat(value).astimezone()
    return moment.strftime("%d/%m/%Y %H:%M")


def num(value: float, digits: int = 1) -> str:
    return f"{value:.{digits}f}".replace(".", ",")


def percent(value: float) -> str:
    if value > 0.999:
        return "> 99,9 %"
    return "< 0,1 %" if value < 0.001 else f"{num(100 * value)} %"


def md(text: str) -> str:
    """Neutralise le Markdown d'un texte importé : ni lien actif, ni image distante."""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|<>$~:&])", r"\\\1", " ".join(text.split()))


def decision(detail: str) -> str:
    """« Décision : VALIDATED » -> « Validé »."""
    code = detail.rsplit(" ", 1)[-1]
    return STATUS[code][0] if code in STATUS else detail


def badge(status: str) -> None:
    label, color = STATUS[status]
    st.badge(label, color=color)


def flash(message: str, kind: str = "success") -> None:
    """Message conservé après le rechargement de la page."""
    st.session_state["flash"] = (kind, message)


def act(call, success: str) -> None:
    try:
        call()
    except ApiError as exc:
        flash(exc.message, "error")
    else:
        flash(success)
    st.rerun()


def open_report(report_id: str) -> None:
    st.session_state["selected"] = report_id
    st.switch_page(PAGE_REPORTS)


def api() -> ApiClient:
    return ApiClient(API_URL, st.session_state["api_key"])


def me() -> str:
    return st.session_state["active_org"]


def select_org() -> None:
    st.session_state["active_org"] = st.session_state["org"]


# ----------------------------------------------------------------------- session
def sidebar() -> bool:
    with st.sidebar:
        st.subheader("Organisation connectée")
        # Streamlit oublie les widgets au changement de page : le choix est gardé à part.
        st.session_state["org"] = st.session_state.setdefault("active_org", "A")
        org = st.radio("Organisation", ["A", "B", "C"], format_func=lambda o: f"Organisation {o}", key="org",
                       label_visibility="collapsed", on_change=select_org)
        if DEMO:
            key = CONFIG.get(f"ORG_{org}_API_KEY") or ""
            st.caption("Mode démonstration : la clé de chaque organisation est lue dans .env.")
        else:
            key = st.text_input("Clé d'API", type="password", key=f"key_{org}")
        st.session_state["api_key"] = key
        if not key:
            st.info("Saisir la clé d'API de l'organisation. En démonstration : `python scripts/init_env.py`.")
            return False
        try:
            health = api().get("/health")
            api().get("/api/v1/organizations")
        except ApiError as exc:
            st.error(exc.message)
            if exc.status == 0:
                st.caption("Lancer l'API : `uvicorn backend.main:app`")
            return False
        st.divider()
        st.caption("État des services")
        misp, chain = health["misp"], health["blockchain"]
        services = [("API", True, ""), ("MISP simulé" if misp["mode"] == "mock" else "MISP", misp["available"],
                                        misp.get("message", "")),
                    ("Ethereum", chain["available"], chain.get("message", ""))]
        for name, available, message in services:
            icon = ":green[:material/check_circle:]" if available else ":red[:material/error:]"
            st.markdown(f"{icon} {name}" + ("" if available else " indisponible"))
            if message:
                st.caption(message)
    return True


# -------------------------------------------------------------- tableau de bord
def page_dashboard() -> None:
    st.title("Tableau de bord")
    reports = api().get("/api/v1/reports")
    counts = pd.Series([r["status"] for r in reports]).value_counts()
    scores = [r["score"] for r in reports if r["score"] is not None]
    for column, (label, value) in zip(st.columns(4), [
            ("Rapports", len(reports)), ("En attente de votes", int(counts.get("PENDING", 0))),
            ("Validés", int(counts.get("VALIDATED", 0))),
            ("Fiabilité moyenne", num(sum(scores) / len(scores)) if scores else "-")]):
        column.metric(label, value, border=True)

    todo = []
    for report in reports:
        if report["status"] == "PENDING" and report["owner"] != me():
            votes = api().get(f"/api/v1/reports/{report['report_id']}/status")["votes"]
            if any(v["organization"] == me() and not v["voted"] for v in votes):
                todo.append(report)
    if todo:
        st.subheader("Votre vote est attendu")
        for report in todo:
            with st.container(border=True, horizontal=True, vertical_alignment="center"):
                st.markdown(f"**{report['report_id']}** · {md(report['title'])}  \nSoumis par l'organisation {report['owner']}")
                if st.button("Examiner et voter", key=f"todo_{report['report_id']}", type="primary"):
                    open_report(report["report_id"])

    st.subheader("Rapports")
    if not reports:
        st.info("Aucun rapport pour l'instant.")
        if st.button("Importer un premier rapport", type="primary"):
            st.switch_page(PAGE_NEW)
        return
    table = pd.DataFrame([{
        "Identifiant": r["report_id"], "Titre": r["title"], "Émetteur": r["owner"],
        "Catégorie": CATEGORY.get(r["category"], "-"), "Statut": STATUS[r["status"]][0], "IOC": r["ioc_count"],
        "MITRE": r["technique_count"], "Fiabilité": r["score"]} for r in reports])
    picked = st.dataframe(table, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row",
                          key="reports_table", column_config={
                              "Titre": st.column_config.TextColumn(width="medium"),
                              "Fiabilité": st.column_config.NumberColumn(format="%.1f", help="Score S sur 100")})
    st.caption("Cocher une ligne pour ouvrir le rapport.")
    if picked.selection.rows:
        open_report(reports[picked.selection.rows[0]]["report_id"])


# --------------------------------------------------------------- nouveau rapport
FIELDS = {"title": "", "text": "", "source": "", "source_url": "", "published_at": None, "is_synthetic": False}


def fill_form(data: dict) -> None:
    for name, default in FIELDS.items():
        value = data.get(name) or default
        if name == "published_at" and value:
            value = datetime.fromisoformat(value).date()
        st.session_state[f"form_{name}"] = value


def page_new() -> None:
    st.title("Nouveau rapport")
    left, right = st.columns(2)
    examples = {p.stem: p for p in sorted((ROOT / "data" / "demo").glob("*.json"))}
    names = {p: json.loads(path.read_text("utf-8"))["title"] for p, path in examples.items()}
    choice = left.selectbox("Exemple de démonstration", list(examples), index=None, format_func=names.get,
                            placeholder="Choisir un rapport fictif")
    upload = right.file_uploader("Fichier .txt, .md ou .json", type=["txt", "md", "json"])
    if choice and st.session_state.get("loaded") != choice:
        st.session_state["loaded"] = choice
        fill_form(json.loads(examples[choice].read_text("utf-8")))
    elif upload and st.session_state.get("loaded") != upload.file_id:
        st.session_state["loaded"] = upload.file_id
        try:
            content = upload.getvalue().decode("utf-8")
            data = json.loads(content) if upload.name.endswith(".json") else {
                "title": Path(upload.name).stem.replace("_", " "), "text": content}
            fill_form(data)
        except (ValueError, AttributeError, TypeError):
            st.error("Fichier illisible : il doit être en UTF-8, et un .json doit contenir un objet avec title et text.")

    for name, default in FIELDS.items():
        st.session_state.setdefault(f"form_{name}", default)
    with st.form("report"):
        st.text_input("Titre", key="form_title", max_chars=300)
        st.text_area("Texte du rapport (anglais)", key="form_text", height=260,
                     help="Le modèle est entraîné sur des rapports en anglais.")
        a, b, c = st.columns(3)
        a.text_input("Source", key="form_source")
        b.text_input("Lien vers la source", key="form_source_url")
        c.date_input("Date de publication", key="form_published_at", format="DD/MM/YYYY")
        st.checkbox("Rapport fictif (données synthétiques)", key="form_is_synthetic")
        sent = st.form_submit_button("Importer et analyser", type="primary")
    if sent:
        body = {name: st.session_state[f"form_{name}"] or None for name in FIELDS}
        body["is_synthetic"] = bool(body["is_synthetic"])
        body["published_at"] = body["published_at"].isoformat() if body["published_at"] else None
        if not body["title"] or not body["text"]:
            st.error("Le titre et le texte sont obligatoires.")
            return
        try:
            with st.spinner("Extraction des IOC, classification et enrichissement MITRE..."):
                report = api().post("/api/v1/reports/analyze", body)
        except ApiError as exc:
            st.error(exc.message)
            if exc.details.get("report_id"):
                st.session_state["duplicate"] = exc.details["report_id"]
        else:
            st.session_state.pop("duplicate", None)
            for name in FIELDS:
                del st.session_state[f"form_{name}"]
            flash(f"Rapport {report['report_id']} importé et analysé.")
            open_report(report["report_id"])
    if st.session_state.get("duplicate") and st.button(f"Ouvrir {st.session_state['duplicate']}"):
        open_report(st.session_state.pop("duplicate"))


# --------------------------------------------------------------- détail d'un rapport
def tab_analysis(report: dict) -> None:
    analysis = report["analysis"]
    if not analysis:
        st.info("Ce rapport est importé, mais pas encore analysé.")
        if report["owner"] == me() and st.button("Analyser", type="primary"):
            act(lambda: api().post("/api/v1/reports/analyze", {"report_id": report["report_id"]}), "Analyse terminée.")
        return
    for alert in analysis["alerts"]:
        st.warning(md(alert["message"]))
    left, right = st.columns(2, gap="large")
    with left:
        st.subheader(f"Catégorie : {CATEGORY[analysis['category']]}")
        if analysis["uncertain"]:
            st.caption(f"Confiance insuffisante. Classe la plus probable : {CATEGORY[analysis['predicted_label']]}.")
        for name, value in sorted(analysis["probabilities"].items(), key=lambda x: -x[1]):
            st.progress(value, text=f"{CATEGORY[name]} : {percent(value)}")
    terms = [f for method in analysis["explanation"]["details"].get("methods", [])
             for f in method.get("top_supporting_features", []) if f["group"] == "word"]
    if terms:
        with right:
            st.markdown("**Termes qui ont pesé dans la décision**")
            st.dataframe(pd.DataFrame([{"Terme": f["feature"], "Contribution": f["contribution"]} for f in terms[:6]]),
                         hide_index=True, width="stretch",
                         column_config={"Contribution": st.column_config.NumberColumn(format="%.3f")})
            st.caption("Poids TF-IDF du terme multiplié par le coefficient du modèle.")

    st.subheader("Indicateurs (IOC)")
    if analysis["iocs"]:
        st.dataframe(pd.DataFrame([{
            "Type": i["type"], "Valeur": i["value"], "Vu": i["count"], "Confiance": i["confidence"],
            "Avis": "À vérifier" if i["suspected_false_positive"] else "Exploitable",
            "Déjà connu dans": ", ".join(i["known_in"]) or "-"} for i in analysis["iocs"]]),
            hide_index=True, width="stretch", column_config={
                "Valeur": st.column_config.TextColumn(width="large"),
                "Confiance": st.column_config.NumberColumn(format="%.2f")})
        st.caption("Un IOC extrait n'est pas forcément malveillant : l'extraction contrôle la forme, pas l'intention.")
    else:
        st.info("Aucun IOC trouvé dans ce texte.")
    for problem in analysis["inconsistencies"]:
        st.warning(f"Incohérence sur `{problem['ioc']}` : {problem['message']}.")
    st.subheader("Techniques MITRE ATT&CK")
    if not analysis["mitre"]:
        st.info("Aucune technique proposée.")
    for technique in analysis["mitre"]:
        with st.expander(f"**{technique['technique_id']}** · {technique['technique_name']} · "
                         f"{MITRE_STATUS[technique['status']]} · confiance {num(technique['confidence'], 2)}"):
            for evidence in technique["evidence"]:
                st.markdown("> " + md(evidence["text"]))
            st.caption(f"Justification : {md(technique['justification'])}")
            st.markdown(f"Tactiques : {', '.join(technique['tactics'])} · [Fiche ATT&CK]({technique['url']})")
    st.caption("Une technique est proposée à partir d'expressions du texte. Ce n'est pas la preuve de son utilisation.")
    with st.expander("Texte du rapport"):
        st.text(report["text"])


def tab_misp(report: dict) -> None:
    if not report["misp"]:
        st.info("Le rapport n'a pas encore d'événement MISP.")
        if report["owner"] == me() and report["analysis"] and st.button("Créer l'événement MISP", type="primary"):
            act(lambda: api().post(f"/api/v1/reports/{report['report_id']}/misp"), "Événement MISP créé.")
        return
    try:
        event = api().get(f"/api/v1/reports/{report['report_id']}/misp")
    except ApiError as exc:
        st.error(exc.message)
        return
    st.markdown(f"**Événement {event['event_id']}** · {md(event['info'])}")
    st.caption(f"UUID {event['uuid']}" + (" · référentiel simulé" if event["mode"] == "mock" else ""))
    st.dataframe(pd.DataFrame([{"Type": a["type"], "Valeur": a["value"], "Détection (to_ids)": a["to_ids"],
                                "Commentaire": a["comment"]} for a in event["attributes"]]),
                 hide_index=True, width="stretch")
    st.markdown("**Tags**")
    st.code("\n".join(event["tags"]), language=None)


def tab_validation(report: dict, status: dict) -> None:
    rid, chain = report["report_id"], status["chain"]
    for warning in status["warnings"]:
        st.warning(warning)
    can_submit = report["owner"] == me() and report["analysis"] and (
        report["status"] == "ANALYZED" or (report["status"] in ("DISPUTED", "INCOMPLETE") and chain["round"] < 2))
    if not chain:
        st.info("Le rapport n'est pas encore soumis. Seule son empreinte SHA-256 sera écrite sur Ethereum.")
    if can_submit:
        if chain:
            st.info("Un second et dernier tour de vote est possible.")
        if st.button("Relancer le vote" if chain else "Soumettre à validation", type="primary"):
            act(lambda: api().post(f"/api/v1/reports/{rid}/submit"), "Empreinte enregistrée sur Ethereum.")
    if not chain:
        return

    columns = st.columns(2)
    for column, vote in zip(columns, status["votes"]):
        with column.container(border=True):
            st.markdown(f"**Organisation {vote['organization']}**")
            if not vote["voted"]:
                st.badge("Pas encore voté", color="gray")
            else:
                st.badge("Favorable" if vote["approve"] else "Défavorable", color="green" if vote["approve"] else "red")
            if vote["comment"]:
                st.caption(md(vote["comment"]))
    mine = next((v for v in status["votes"] if v["organization"] == me()), None)
    expired = datetime.now().timestamp() > chain["voting_deadline"]
    if report["status"] == "PENDING":
        if mine and not mine["voted"] and not expired:
            comment = st.text_input("Motif du vote (facultatif)", key=f"comment_{rid}_{me()}", max_chars=1000)
            with st.container(horizontal=True):
                for label, approve in (("Approuver", True), ("Rejeter", False)):
                    if st.button(label, key=f"vote_{approve}", type="primary" if approve else "secondary"):
                        act(lambda: api().post(f"/api/v1/reports/{rid}/vote",
                                               {"approve": approve, "comment": comment or None}), "Vote enregistré.")
        elif not mine:
            st.caption("L'organisation émettrice ne vote pas sur son propre rapport.")
        if expired and st.button("Clôturer le vote incomplet"):
            act(lambda: api().post(f"/api/v1/reports/{rid}/finalize"), "Vote clôturé.")
        st.caption(f"Date limite de vote : {when(chain['voting_deadline'])}")

    st.subheader("Journal de la blockchain")
    st.dataframe(pd.DataFrame([{"Événement": EVENTS[e["event"]], "Organisation": e["organization"] or "Contrat",
                                "Détail": decision(e["detail"]), "Date": when(e["timestamp"]), "Bloc": e["block"],
                                "Transaction": e["tx_hash"]} for e in chain["events"]]),
                 hide_index=True, width="stretch")

    st.subheader("Vérification d'intégrité")
    st.caption("Empreinte SHA-256 enregistrée sur Ethereum")
    st.code(chain["report_hash"], language=None)
    if st.button("Vérifier les copies enregistrées"):
        st.session_state["verify"] = (rid, api().post(f"/api/v1/reports/{rid}/verify"))
    with st.expander("Tester une version modifiée"):
        text = st.text_area("Modifier un seul caractère suffit à changer l'empreinte. Rien n'est enregistré.",
                            report["text"], height=180, key=f"tamper_{rid}")
        if st.button("Vérifier cette version"):
            st.session_state["verify"] = (rid, api().post(f"/api/v1/reports/{rid}/verify", {"text": text}))
    checked, result = st.session_state.get("verify", (None, None))
    if checked == rid:
        for check in result["checks"]:
            (st.success if check["valid"] else st.error)(f"{check['copy']} : {check['message']}")
            st.code(check["hash"] or "-", language=None)


def tab_score(score: dict | None) -> None:
    if not score:
        st.info("Le score est calculé après l'analyse.")
        return
    left, right = st.columns([1, 2], gap="large", vertical_alignment="center")
    left.metric("Score de fiabilité" + (" (provisoire)" if score["provisional"] else ""), f"{num(score['score'])} / 100")
    right.markdown(f"**{score['formula']}**")
    right.caption(score["note"])
    for column, part in zip(st.columns(3), score["components"]):
        with column.container(border=True):
            st.markdown(f"**{part['symbol']} · {part['label']}**")
            st.progress(part["value"] / 100, text=f"{num(part['value'])} / 100")
            st.caption(f"Poids {num(part['weight'], 2)} : apporte {num(part['contribution'])} points au score")
            for factor in part["factors"]:
                limit = f" / {num(factor['max'], 0)}" if factor["max"] else ""
                st.markdown(f"{factor['label']} : **{num(factor['points'])}**{limit}")


def tab_correlations(report: dict) -> None:
    if not report["analysis"]:
        st.info("Les corrélations sont calculées après l'analyse.")
        return
    rows = api().get(f"/api/v1/reports/{report['report_id']}/correlations")
    linked = [r for r in rows if r["linked"]]
    st.caption("Un lien potentiel ne prouve pas que deux rapports décrivent la même campagne.")
    if not linked:
        st.info("Aucun lien potentiel avec les autres rapports.")
    for row in linked:
        with st.container(border=True):
            head, action = st.columns([5, 1], vertical_alignment="center")
            head.markdown(f"**{row['report_id']}** · {md(row['title'])} · score {num(row['score'], 2)}")
            head.caption(md(row["explanation"]))
            if action.button("Ouvrir", key=f"open_{row['report_id']}"):
                open_report(row["report_id"])
    others = [r for r in rows if not r["linked"]]
    if others:
        with st.expander(f"Rapports comparés sans lien ({len(others)})"):
            st.dataframe(pd.DataFrame([{"Identifiant": r["report_id"], "Titre": r["title"], "Score": r["score"],
                                        "Similarité": r["text_similarity"]} for r in others]),
                         hide_index=True, width="stretch")


def page_reports() -> None:
    reports = api().get("/api/v1/reports")
    if not reports:
        st.title("Rapports")
        st.info("Aucun rapport pour l'instant.")
        return
    titles = {r["report_id"]: r["title"] for r in reports}
    ids = list(titles)[::-1]
    selected = st.session_state.get("selected")
    index = ids.index(selected) if selected in ids else 0
    rid = st.selectbox("Rapport", ids, index=index, format_func=lambda i: f"{i} · {titles[i]}")
    st.session_state["selected"] = rid
    status = api().get(f"/api/v1/reports/{rid}/status")
    report = api().get(f"/api/v1/reports/{rid}")

    st.header(md(report["title"]))
    with st.container(horizontal=True, vertical_alignment="center"):
        badge(report["status"])
        if report["is_synthetic"]:
            st.badge("Données fictives", color="gray")
        details = [f"Émis par l'organisation {report['owner']}", when(report["created_at"])]
        if report["source"]:
            details.append(md(report["source"]))
        st.caption(" · ".join(details))
    tabs = st.tabs(["Analyse", "MISP", "Validation", "Fiabilité", "Corrélations"], key="report_tabs")
    with tabs[0]:
        tab_analysis(report)
    with tabs[1]:
        tab_misp(report)
    with tabs[2]:
        tab_validation(report, status)
    with tabs[3]:
        tab_score(status["reliability"])
    with tabs[4]:
        tab_correlations(report)


# ------------------------------------------------------------------ organisations
def page_organizations() -> None:
    st.title("Organisations et réputation")
    organizations = api().get("/api/v1/organizations")
    for column, org in zip(st.columns(3), organizations):
        with column.container(border=True):
            st.markdown(f"**{org['name']}**")
            if org["reputation"] is None:
                st.metric("Réputation", "-")
                st.caption("Blockchain indisponible")
            else:
                st.metric("Réputation", f"{org['reputation']} / 100")
                st.progress(org["reputation"] / 100)
                st.caption(f"{org['reports']} rapport(s) émis")
                st.code(org["address"], language=None)
    st.markdown("Départ à 50, valeurs bornées entre 10 et 90. Rapport validé : +5. Rapport rejeté : −8. "
                "Vote conforme à la décision : +2. Vote manquant : −2. Désaccord : aucun changement.")
    if any(org["reputation"] is None for org in organizations):
        return
    rows, curves = [], {}
    for org in organizations:
        history = api().get(f"/api/v1/organizations/{org['id']}/reputation")["history"]
        curves[org["id"]] = history
        rows += [{"block": h["block"], "Date": when(h["timestamp"]), "Organisation": org["id"],
                  "Rapport": h["report_id"] or f"n° {h['chain_report_id']} sur la chaîne",
                  "Motif": REASONS[h["reason"]], "Avant": h["previous"], "Après": h["new"]} for h in history]
    st.subheader("Historique")
    if not rows:
        st.info("Aucune décision rendue : les réputations n'ont pas encore changé.")
        return
    st.dataframe(pd.DataFrame(sorted(rows, key=lambda r: (-r["block"], r["Organisation"]))).drop(columns="block"),
                 hide_index=True, width="stretch")


# --------------------------------------------------------------------- évaluation
def page_evaluation() -> None:
    st.title("Évaluation des modules d'analyse")
    path = ROOT / "docs" / "evaluation" / "results.json"
    if not path.exists():
        st.info("Aucun résultat : lancer `python scripts/evaluate.py`.")
        return
    results = json.loads(path.read_text("utf-8"))
    names = {"test": "Test interne : 197 extraits ATT&CK", "cisa_test": "Test externe : 40 avis CISA réels"}
    st.subheader("Classification (TF-IDF et régression logistique)")
    for column, (key, name) in zip(st.columns(2, gap="large"), names.items()):
        r = results["classification"][key]
        with column:
            st.markdown(f"**{name}**")
            a, b = st.columns(2)
            a.metric("Accuracy", num(r["accuracy"], 3))
            b.metric("F1 macro", num(r["macro_f1"], 3))
            st.dataframe(pd.DataFrame([{"Catégorie": CATEGORY[c], "Precision": v["precision"], "Recall": v["recall"],
                                        "F1": v["f1"], "Nb": v["support"]} for c, v in r["per_class"].items()]),
                         hide_index=True, width="stretch",
                         column_config={k: st.column_config.NumberColumn(format="%.3f") for k in ("Precision", "Recall", "F1")})
    st.caption("Nb : nombre de documents. Le test externe ne contient que 2 avis de phishing et 4 de malware : ces deux lignes sont peu significatives.")
    image = path.with_name("confusion_matrix.png")
    if image.exists():
        st.image(str(image), caption="Matrices de confusion")
    left, right = st.columns(2, gap="large")
    ioc, links = results["iocs"]["cisa_test"], results["correlation"]
    with left:
        st.subheader("Extraction des IOC")
        st.dataframe(pd.DataFrame([{"Type": t, "Precision": v["precision"], "Recall": v["recall"], "F1": v["f1"]}
                                   for t, v in [*ioc["per_type"].items(), ("total", ioc["micro"])]]),
                     hide_index=True, width="stretch",
                     column_config={k: st.column_config.NumberColumn(format="%.3f") for k in ("Precision", "Recall", "F1")})
        st.caption("45 avis CISA, comparés aux IOC publiés par leurs auteurs.")
    with right:
        st.subheader("Corrélation")
        labels = {"none": "Aucun lien", "same_threat": "Même menace, sans IOC commun", "shared_hash": "Hash commun"}
        st.dataframe(pd.DataFrame([{"Relation annotée": labels.get(k, k), "Paires": v["pairs"],
                                    "Signalées": v["linked"]} for k, v in links["by_type"].items()]),
                     hide_index=True, width="stretch")
        st.caption("Les liens par IOC sont retrouvés. Deux textes courts sur une même menace, sans IOC commun, ne le sont pas.")


# --------------------------------------------------------------------- navigation
PAGE_DASHBOARD = st.Page(page_dashboard, title="Tableau de bord", icon=":material/dashboard:", default=True)
PAGE_NEW = st.Page(page_new, title="Nouveau rapport", icon=":material/note_add:", url_path="nouveau")
PAGE_REPORTS = st.Page(page_reports, title="Rapports", icon=":material/description:", url_path="rapports")
PAGE_ORGS = st.Page(page_organizations, title="Organisations", icon=":material/groups:", url_path="organisations")
PAGE_EVAL = st.Page(page_evaluation, title="Évaluation", icon=":material/monitoring:", url_path="evaluation")

page = st.navigation([PAGE_DASHBOARD, PAGE_NEW, PAGE_REPORTS, PAGE_ORGS, PAGE_EVAL])
if sidebar():
    kind, message = st.session_state.pop("flash", (None, None))
    if message:
        getattr(st, kind)(message)
    try:
        page.run()
    except ApiError as error:
        st.error(error.message)
else:
    st.title("Plateforme CTI")
    st.info("L'interface attend une connexion à l'API : voir le message dans la barre latérale.")
