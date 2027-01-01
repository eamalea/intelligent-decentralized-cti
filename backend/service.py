"""Orchestration du parcours : import -> analyse -> MISP -> Ethereum -> votes -> score."""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import unicodedata
from functools import lru_cache

from .analysis import CTIAnalyzer, run_analysis
from .blockchain.canonical import canonical_bytes, report_hash
from .blockchain.client import BlockchainClient
from .config import ORG_IDS, ROOT, Settings
from .correlation.engine import correlate
from .errors import BlockchainError, Conflict, Forbidden, NotFound, PlatformError
from .misp import MispClient, create_misp_client
from .misp.mapping import build_event
from .scoring import reliability
from .storage import Storage, now

log = logging.getLogger("cti.service")
OPEN_STATUSES = ("IMPORTED", "ANALYZED")
RETRY_STATUSES = ("DISPUTED", "INCOMPLETE")


def content_fingerprint(title: str, text: str) -> str:
    """Détecte un même contenu malgré la casse, les espaces et les variantes Unicode."""
    normalized = " ".join(unicodedata.normalize("NFKC", f"{title}\n{text}").casefold().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def background_texts() -> list[str]:
    path = ROOT / "data" / "splits" / "train.jsonl"
    if not path.exists():
        return []
    return [json.loads(line)["text"] for line in path.read_text("utf-8").splitlines() if line.strip()]


class CtiService:
    def __init__(self, settings: Settings, analyzer=None, misp: MispClient | None = None,
                 chain: BlockchainClient | None = None, storage: Storage | None = None) -> None:
        self.settings = settings
        self.analyzer = analyzer or CTIAnalyzer()
        self.misp = misp or create_misp_client(settings)
        self.chain = chain or BlockchainClient(settings.web3_provider_url, settings.deployment_file,
                                               settings.org_private_keys)
        self.storage = storage or Storage(settings.database_path)
        # Les écritures touchent trois systèmes : on les sérialise pour éviter les doublons.
        self._write = threading.RLock()

    # ------------------------------------------------------------- utilitaires
    def _get(self, report_id: str) -> dict:
        report = self.storage.get(report_id)
        if report is None:
            raise NotFound(f"Rapport {report_id} introuvable.")
        return report

    @staticmethod
    def _require_owner(report: dict, org: str, action: str) -> None:
        if report["owner"] != org:
            raise Forbidden(f"Seule l'organisation {report['owner']} peut {action} ce rapport.")

    @staticmethod
    def _require_analysis(report: dict) -> None:
        if not report["analysis"]:
            raise Conflict("Le rapport doit d'abord être analysé.")

    def _sync(self, report: dict) -> tuple[dict, dict | None, list[str]]:
        """Aligne le statut local sur la chaîne, seule source de vérité des décisions."""
        link = report["chain"]
        if not link:
            return report, None, []
        try:
            if self.chain.deployment_id() != link["deployment_id"]:
                report = self._save_chain(report, None, "ANALYZED")
                self.storage.log("system", "chain_reset", report["report_id"], previous=link)
                return report, None, ["Le contrat a été redéployé : ce rapport doit être soumis à nouveau."]
            last = link.get("last_state")
            if last and last["status"] != "PENDING":
                return report, last, []  # une décision est définitive : inutile de relire la chaîne
            onchain = self.chain.report(link["chain_report_id"])
        except BlockchainError as exc:
            return report, link.get("last_state"), [f"{exc.message} Dernier état connu affiché."]
        if last != onchain or report["status"] != onchain["status"]:
            report = self._save_chain(report, {**link, "last_state": onchain}, onchain["status"])
        return report, onchain, []

    def _save_chain(self, report: dict, chain: dict | None, status: str) -> dict:
        """Met à jour l'état de la chaîne sans écraser un vote ou une soumission simultanés."""
        with self._write:
            fresh = self._get(report["report_id"])
            if fresh["chain"] and fresh["chain"]["tx_hash"] == report["chain"]["tx_hash"]:
                fresh = {**fresh, "chain": chain, "status": status}
                self.storage.save(fresh)
        return fresh

    def _reputations(self) -> dict[str, int]:
        try:
            return {org: data["reputation"] for org, data in self.chain.organizations().items()}
        except BlockchainError:
            return {}

    def _score(self, report: dict, onchain: dict | None, reputations: dict[str, int]) -> dict | None:
        return reliability(report, onchain, reputations.get(report["owner"])) if report["analysis"] else None

    # -------------------------------------------------------------- présentation
    def _summary(self, report: dict, score: dict | None) -> dict:
        analysis = report["analysis"]
        return {
            **{k: report[k] for k in ("report_id", "title", "owner", "status", "created_at", "source", "is_synthetic")},
            "category": analysis["category"] if analysis else None,
            "ioc_count": len(analysis["iocs"]) if analysis else 0,
            "technique_count": len(analysis["mitre"]) if analysis else 0,
            "misp_event_id": report["misp"]["event_id"] if report["misp"] else None,
            "score": score["score"] if score else None,
        }

    def _detail(self, report: dict) -> dict:
        report, onchain, _ = self._sync(report)
        score = self._score(report, onchain, self._reputations())
        analysis = report["analysis"]
        return {
            **self._summary(report, score),
            **{k: report[k] for k in ("text", "source_url", "published_at", "language", "analysis", "misp", "chain")},
            "iocs": [{"type": i["type"], "value": i["value"]} for i in analysis["iocs"]] if analysis else [],
            "mitre_techniques": [m["technique_id"] for m in analysis["mitre"]] if analysis else [],
            "reliability": score,
        }

    # ------------------------------------------------------------------ parcours
    def import_report(self, org: str, data: dict) -> dict:
        fingerprint = content_fingerprint(data["title"], data["text"])
        with self._write:
            existing = self.storage.find_by_fingerprint(fingerprint)
            if existing:
                raise Conflict(f"Doublon : ce contenu est déjà enregistré ({existing}).", report_id=existing)
            published = data.get("published_at")
            report = self.storage.insert(fingerprint, {
                "title": data["title"], "text": data["text"].replace("\r\n", "\n"), "source": data.get("source"),
                "source_url": data.get("source_url"), "published_at": str(published) if published else None,
                "language": data.get("language", "en"), "is_synthetic": data.get("is_synthetic", False),
                "owner": org, "status": "IMPORTED", "created_at": now(),
                "analysis": None, "misp": None, "chain": None, "vote_comments": {},
            })
            self.storage.log(org, "import", report["report_id"])
        return self._detail(report)

    def analyze(self, org: str, report_id: str) -> dict:
        with self._write:
            report = self._get(report_id)
            self._require_owner(report, org, "analyser")
            if report["misp"] or report["status"] not in OPEN_STATUSES:
                raise Conflict("L'analyse est figée : le rapport est déjà publié dans MISP ou soumis.")
            analysis = run_analysis(self.analyzer, report["title"], report["text"], report_id, report["source"])
            self._flag_known_iocs(report, analysis)
            report = {**report, "analysis": analysis, "status": "ANALYZED"}
            self.storage.save(report)
            self.storage.log(org, "analyze", report_id, category=analysis["category"])
        return self._detail(report)

    def analyze_new(self, org: str, data: dict) -> dict:
        return self.analyze(org, self.import_report(org, data)["report_id"])

    def _flag_known_iocs(self, report: dict, analysis: dict) -> None:
        """Recherche chaque IOC dans la base et dans MISP avant tout ajout."""
        usable = {(i["type"], i["value"]): i for i in analysis["iocs"] if not i["suspected_false_positive"]}
        own_label = analysis["predicted_label"]
        for other in self.storage.all():
            if other["report_id"] == report["report_id"] or not other["analysis"]:
                continue
            shared = [usable[key] for i in other["analysis"]["iocs"]
                      if (key := (i["type"], i["value"])) in usable]
            for ioc in shared:
                ioc["known_in"].append(other["report_id"])
            values = ", ".join(i["value"] for i in shared[:3])
            if shared and other["status"] == "REJECTED":
                analysis["alerts"].append({"code": "ioc_in_rejected_report", "report_id": other["report_id"],
                                           "message": f"{values} figure dans {other['report_id']}, rejeté par les "
                                                      "validateurs : à vérifier."})
            if shared and other["analysis"]["predicted_label"] != own_label:
                analysis["alerts"].append({"code": "category_conflict", "report_id": other["report_id"],
                                           "message": f"{values} est associé à « {other['analysis']['predicted_label']} » "
                                                      f"dans {other['report_id']} et à « {own_label} » ici."})
        try:
            known = self.misp.search_iocs([value for _, value in usable])
        except PlatformError as exc:
            log.warning("recherche MISP impossible : %s", exc.message)
            analysis["alerts"].append({"code": "misp_search_skipped", "report_id": None,
                                       "message": f"Recherche des IOC dans MISP non effectuée : {exc.message}"})
            return
        for (_, value), ioc in usable.items():
            ioc["known_in"] += [f"MISP #{event_id}" for event_id in known.get(value, [])]

    def publish_misp(self, org: str, report_id: str) -> dict:
        with self._write:
            report = self._get(report_id)
            self._require_owner(report, org, "publier")
            self._require_analysis(report)
            if report["misp"]:
                raise Conflict(f"Rapport déjà publié : événement MISP {report['misp']['event_id']}.",
                               event_id=report["misp"]["event_id"])
            self._ensure_misp(org, report)
        return self.misp_event(report_id)

    def _ensure_misp(self, org: str, report: dict) -> dict:
        if report["misp"]:
            return report
        canonical = canonical_bytes(report)
        event = None
        # Reprise après une coupure : l'événement a pu être créé sans que la réponse nous parvienne.
        # La copie canonique départage nos événements de ceux d'une base précédente.
        for event_id in self.misp.find_events(report["report_id"]):
            if self.misp.get_canonical(event_id) == canonical:
                event = self.misp.get_event(event_id)
        event = event or self.misp.create_event(build_event(report, canonical))
        report["misp"] = {"event_id": event["event_id"], "uuid": event["uuid"], "mode": self.misp.mode,
                          "created_at": now()}
        self.storage.save(report)
        self.storage.log(org, "misp_publish", report["report_id"], event_id=event["event_id"], mode=self.misp.mode)
        return report

    def misp_event(self, report_id: str) -> dict:
        report = self._get(report_id)
        if not report["misp"]:
            raise NotFound("Ce rapport n'a pas encore d'événement MISP.")
        return {**self.misp.get_event(report["misp"]["event_id"]), "mode": report["misp"]["mode"]}

    def submit(self, org: str, report_id: str) -> dict:
        with self._write:
            report = self._get(report_id)
            self._require_owner(report, org, "soumettre")
            self._require_analysis(report)
            report, _, _ = self._sync(report)
            if report["status"] != "ANALYZED" and report["status"] not in RETRY_STATUSES:
                raise Conflict(f"Rapport déjà soumis (statut {report['status']}).")
            self.chain.deployment_id()  # échoue avant de créer un événement MISP inutile
            report = self._ensure_misp(org, report)
            digest = report_hash(report)
            link = self.chain.submit(org, digest)
            report = {**report, "status": "PENDING", "chain": link, "vote_comments": {}}
            self.storage.save(report)
            self.storage.log(org, "submit", report_id, hash=digest, tx=link["tx_hash"])
        return self.status(report_id)

    def _submitted(self, report_id: str) -> dict:
        report, onchain, warnings = self._sync(self._get(report_id))
        if not report["chain"]:
            raise Conflict(warnings[0] if warnings else "Le rapport n'a pas encore été soumis à validation.")
        return report

    def vote(self, org: str, report_id: str, approve: bool, comment: str | None) -> dict:
        with self._write:
            report = self._submitted(report_id)
            tx = self.chain.vote(org, report["chain"]["chain_report_id"], approve)
            report["vote_comments"][org] = {"comment": comment, "tx_hash": tx, "at": now()}
            self.storage.save(report)
            self.storage.log(org, "vote", report_id, approve=approve, tx=tx)
        return self.status(report_id)

    def finalize(self, org: str, report_id: str) -> dict:
        with self._write:
            report = self._submitted(report_id)
            tx = self.chain.finalize(org, report["chain"]["chain_report_id"])
            self.storage.log(org, "finalize", report_id, tx=tx)
        return self.status(report_id)

    # ------------------------------------------------------------------ lectures
    def list_reports(self) -> list[dict]:
        reputations = self._reputations()
        rows = []
        for report in self.storage.all():
            report, onchain, _ = self._sync(report)
            rows.append(self._summary(report, self._score(report, onchain, reputations)))
        return rows

    def report(self, report_id: str) -> dict:
        return self._detail(self._get(report_id))

    def status(self, report_id: str) -> dict:
        report, onchain, warnings = self._sync(self._get(report_id))
        available = self.chain.health()["available"]
        chain, votes = None, []
        if onchain:
            chain = {**{k: v for k, v in report["chain"].items() if k != "last_state"},
                     **{k: v for k, v in onchain.items() if k != "votes"}}
            chain["events"] = self.chain.report_events(chain["chain_report_id"]) if available and not warnings else []
            votes = [{**v, "comment": report["vote_comments"].get(v["organization"], {}).get("comment")}
                     for v in onchain["votes"]]
        return {"report_id": report_id, "status": report["status"], "chain_available": available, "chain": chain,
                "votes": votes, "reliability": self._score(report, onchain, self._reputations()), "warnings": warnings}

    def verify(self, report_id: str, text: str | None = None) -> dict:
        """Recalcule l'empreinte de chaque copie hors chaîne et la compare au contrat."""
        report = self._submitted(report_id)
        chain_id = report["chain"]["chain_report_id"]
        onchain = self.chain.report(chain_id)["report_hash"]

        def check(label: str, digest: str | None, message: str = "") -> dict:
            valid = bool(digest) and self.chain.verify(chain_id, digest)
            return {"copy": label, "hash": digest, "valid": valid,
                    "message": message or ("Empreinte identique." if valid else "Empreinte différente : contenu modifié.")}

        if text is not None:
            checks = [check("Version proposée", report_hash(report, text))]
        else:
            checks = [check("Base applicative", report_hash(report))]
            try:
                copy = self.misp.get_canonical(report["misp"]["event_id"])
                digest = "0x" + hashlib.sha256(copy).hexdigest() if copy else None
                checks.append(check("Copie MISP", digest, "" if copy else "Copie absente de l'événement MISP."))
            except PlatformError as exc:
                checks.append({"copy": "Copie MISP", "hash": None, "valid": False,
                               "message": f"Vérification impossible : {exc.message}"})
        return {"report_id": report_id, "onchain_hash": onchain, "checks": checks,
                "intact": all(c["valid"] for c in checks)}

    def correlations(self, report_id: str) -> list[dict]:
        report = self._get(report_id)
        self._require_analysis(report)
        others = [r for r in self.storage.all() if r["report_id"] != report_id and r["analysis"]]
        return correlate(report, others, background_texts())

    def audit(self, report_id: str) -> list[dict]:
        self._get(report_id)
        return self.storage.audit(report_id)

    def organizations(self) -> list[dict]:
        try:
            chain = self.chain.organizations()
        except BlockchainError:
            chain = {}
        owners = [r["owner"] for r in self.storage.all()]
        return [{"id": org, "name": f"Organisation {org}", **chain.get(org, {}), "reports": owners.count(org)}
                for org in ORG_IDS]

    def reputation(self, org: str) -> dict:
        if org not in ORG_IDS:
            raise NotFound(f"Organisation {org} inconnue.")
        current = self.chain.organizations()[org]
        deployment = self.chain.deployment_id()
        # Un rapport rejoué a plusieurs identifiants sur la chaîne : l'audit garde chaque soumission.
        names = {}
        for r in self.storage.all():
            if r["chain"] and r["chain"]["deployment_id"] == deployment:
                names[r["chain"]["report_hash"]] = r["report_id"]
        history = [{**row, "report_id": names.get(self.chain.report(row["chain_report_id"])["report_hash"])}
                   for row in self.chain.reputation_history(org)]
        return {"organization": org, "address": current["address"], "reputation": current["reputation"],
                **self.chain.reputation_rules(), "history": history}

    def health(self) -> dict:
        return {"api": {"available": True}, "misp": self.misp.health(), "blockchain": self.chain.health()}
