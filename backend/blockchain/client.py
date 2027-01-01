"""Adaptateur Web3.py du contrat CTIValidation."""
from __future__ import annotations

import json
import threading
from pathlib import Path

import requests
from web3 import Web3
from web3.exceptions import ContractLogicError, Web3Exception, Web3RPCError

from ..errors import BlockchainError, BlockchainUnavailable, Conflict, Forbidden, NotFound, PlatformError

STATUSES = ("PENDING", "VALIDATED", "REJECTED", "DISPUTED", "INCOMPLETE")

# message du contrat -> (erreur métier, message utilisateur)
REVERTS: dict[str, tuple[type[PlatformError], str]] = {
    "Self-validation forbidden": (Forbidden, "Une organisation ne peut pas voter sur son propre rapport."),
    "Not an eligible voter": (Forbidden, "Cette organisation n'est pas un validateur de ce rapport."),
    "Organization not registered": (Forbidden, "Organisation non autorisée par le contrat."),
    "Only original submitter": (Forbidden, "Seule l'organisation émettrice peut soumettre à nouveau ce rapport."),
    "Organization already voted": (Conflict, "Cette organisation a déjà voté sur ce rapport."),
    "Report already submitted": (Conflict, "Cette empreinte est déjà enregistrée sur la chaîne."),
    "No voting round left": (Conflict, "Les deux tours de vote autorisés sont épuisés."),
    "Report is not pending": (Conflict, "La décision est déjà rendue pour ce rapport."),
    "Voting period is over": (Conflict, "Le délai de vote est dépassé."),
    "Voting period is open": (Conflict, "Le délai de vote n'est pas encore écoulé."),
    "Report not found": (NotFound, "Rapport inconnu du contrat."),
}


def translate_revert(message: str) -> PlatformError:
    for reason, (error, text) in REVERTS.items():
        if reason in message:
            return error(text, contract_reason=reason)
    return BlockchainError(f"Transaction refusée par le contrat : {message}")


class BlockchainClient:
    """Se (re)connecte à chaque changement de déploiement, sans redémarrer l'API."""

    def __init__(self, provider_url: str, deployment_file: Path, private_keys: dict[str, str] | None = None) -> None:
        self.provider_url = provider_url
        self.deployment_file = Path(deployment_file)
        self._private_keys = private_keys or {}
        self._w3 = Web3(Web3.HTTPProvider(provider_url, request_kwargs={"timeout": 10}))
        self._deployment: dict | None = None
        self._contract = None
        self._mtime: float | None = None
        self._lock = threading.RLock()

    # -------------------------------------------------------------- connexion
    def _load(self):
        with self._lock:
            try:
                mtime = self.deployment_file.stat().st_mtime
            except FileNotFoundError:
                raise BlockchainUnavailable("Contrat non déployé : lancer « npm run deploy:local » dans blockchain/.") from None
            if mtime != self._mtime:
                deployment = json.loads(self.deployment_file.read_text("utf-8"))
                self._contract = self._w3.eth.contract(address=deployment["address"], abi=deployment["abi"])
                self._deployment, self._mtime = deployment, mtime
            return self._contract, self._deployment

    def _connected(self):
        contract, deployment = self._load()
        try:
            block = self._w3.eth.get_block(deployment["blockNumber"])
        except requests.RequestException:
            raise BlockchainUnavailable("Nœud Ethereum injoignable : lancer « npm run node » dans blockchain/.") from None
        except Web3Exception:
            block = None
        # Un nœud redémarré est vide : le bloc de déploiement n'existe plus ou a changé.
        if block is None or Web3.to_hex(block["hash"]) != deployment["deploymentId"]:
            raise BlockchainUnavailable("Le nœud a été redémarré : relancer « npm run deploy:local » dans blockchain/.")
        return contract, deployment

    def _call(self, function):
        try:
            return function.call()
        except ContractLogicError as exc:
            raise translate_revert(str(exc)) from exc
        except requests.RequestException as exc:
            raise BlockchainUnavailable("Nœud Ethereum injoignable.") from exc
        except Web3Exception as exc:
            raise BlockchainError(f"Lecture impossible sur la chaîne : {exc}") from exc

    def _transact(self, org: str, function) -> dict:
        _, deployment = self._connected()
        sender = deployment["organizations"][org]
        try:
            function.call({"from": sender})  # simulation : donne le motif de refus sans dépenser de gas
            if org in self._private_keys:
                account = self._w3.eth.account.from_key(self._private_keys[org])
                if account.address != sender:
                    raise BlockchainError(f"ORG_{org}_PRIVATE_KEY ne correspond pas à l'adresse enregistrée.")
                tx = function.build_transaction({"from": sender, "nonce": self._w3.eth.get_transaction_count(sender)})
                tx_hash = self._w3.eth.send_raw_transaction(account.sign_transaction(tx).raw_transaction)
            else:
                tx_hash = function.transact({"from": sender})
            receipt = self._w3.eth.wait_for_transaction_receipt(tx_hash, timeout=30)
        except (ContractLogicError, Web3RPCError) as exc:
            raise translate_revert(str(exc)) from exc
        except requests.RequestException as exc:
            raise BlockchainUnavailable("Nœud Ethereum injoignable pendant la transaction.") from exc
        except Web3Exception as exc:
            raise BlockchainError(f"Transaction non confirmée : {exc}") from exc
        if receipt["status"] != 1:
            raise BlockchainError("Transaction annulée par le contrat.")
        return receipt

    # -------------------------------------------------------------- écritures
    def submit(self, org: str, report_hash: str) -> dict:
        with self._lock:
            contract, deployment = self._connected()
            receipt = self._transact(org, contract.functions.submitReport(Web3.to_bytes(hexstr=report_hash)))
            event = contract.events.ReportSubmitted().process_receipt(receipt)[0]["args"]
        return {"chain_report_id": event["reportId"], "report_hash": report_hash,
                "tx_hash": Web3.to_hex(receipt["transactionHash"]), "deployment_id": deployment["deploymentId"],
                "contract_address": deployment["address"]}

    def vote(self, org: str, chain_report_id: int, approve: bool) -> str:
        with self._lock:
            contract, _ = self._connected()
            receipt = self._transact(org, contract.functions.voteReport(chain_report_id, approve))
        return Web3.to_hex(receipt["transactionHash"])

    def finalize(self, org: str, chain_report_id: int) -> str:
        with self._lock:
            contract, _ = self._connected()
            receipt = self._transact(org, contract.functions.finalizeReport(chain_report_id))
        return Web3.to_hex(receipt["transactionHash"])

    # --------------------------------------------------------------- lectures
    def deployment_id(self) -> str:
        return self._connected()[1]["deploymentId"]

    def report(self, chain_report_id: int) -> dict:
        contract, deployment = self._connected()
        r = self._call(contract.functions.getReport(chain_report_id))
        r = r if isinstance(r, dict) else r._asdict() if hasattr(r, "_asdict") else dict(zip(
            ("reportHash", "submitter", "status", "approvals", "rejections", "votesCast", "eligibleVotes", "round",
             "submitterReputation", "submittedAt", "votingDeadline", "finalizedAt"), r))
        votes = []
        for org, address in deployment["organizations"].items():
            eligible, voted, approve = self._call(contract.functions.getVote(chain_report_id, address))
            if eligible:
                votes.append({"organization": org, "address": address, "voted": voted,
                              "approve": approve if voted else None})
        return {
            "report_hash": Web3.to_hex(r["reportHash"]), "submitter": r["submitter"],
            "status": STATUSES[r["status"]], "approvals": r["approvals"], "rejections": r["rejections"],
            "votes_cast": r["votesCast"], "eligible_votes": r["eligibleVotes"], "round": r["round"],
            "submitter_reputation": r["submitterReputation"], "submitted_at": r["submittedAt"],
            "voting_deadline": r["votingDeadline"], "finalized_at": r["finalizedAt"] or None, "votes": votes,
        }

    def verify(self, chain_report_id: int, candidate_hash: str) -> bool:
        contract, _ = self._connected()
        return self._call(contract.functions.verifyReport(chain_report_id, Web3.to_bytes(hexstr=candidate_hash)))

    def organizations(self) -> dict[str, dict]:
        contract, deployment = self._connected()
        return {org: {"address": address, "reputation": self._call(contract.functions.getReputation(address))}
                for org, address in deployment["organizations"].items()}

    def reputation_rules(self) -> dict:
        contract, _ = self._connected()
        f = contract.functions
        return {"initial": self._call(f.REPUTATION_INITIAL()),
                "bounds": [self._call(f.REPUTATION_MIN()), self._call(f.REPUTATION_MAX())]}

    def _events(self, event, filters: dict) -> list:
        _, deployment = self._connected()
        try:
            return event.get_logs(from_block=deployment["blockNumber"], argument_filters=filters)
        except requests.RequestException as exc:
            raise BlockchainUnavailable("Nœud Ethereum injoignable.") from exc
        except Web3Exception as exc:
            raise BlockchainError(f"Journal de la chaîne illisible : {exc}") from exc

    def _row(self, log) -> dict:
        block = self._w3.eth.get_block(log["blockNumber"])
        return {"event": log["event"], "block": log["blockNumber"], "timestamp": block["timestamp"],
                "tx_hash": Web3.to_hex(log["transactionHash"])}

    def report_events(self, chain_report_id: int) -> list[dict]:
        """Historique vérifiable d'un rapport (soumission, votes, décision)."""
        contract, deployment = self._connected()
        names = {address: org for org, address in deployment["organizations"].items()}
        rows = []
        for event in (contract.events.ReportSubmitted, contract.events.VoteCast, contract.events.ReportFinalized):
            for log in self._events(event, {"reportId": chain_report_id}):
                args = log["args"]
                row = self._row(log) | {"_order": (log["blockNumber"], log["logIndex"])}
                if log["event"] == "ReportSubmitted":
                    row |= {"organization": names.get(args["submitter"]), "detail": "Empreinte enregistrée"}
                elif log["event"] == "VoteCast":
                    row |= {"organization": names.get(args["organization"]),
                            "detail": "Vote favorable" if args["approve"] else "Vote défavorable"}
                else:
                    row |= {"organization": None, "detail": f"Décision : {STATUSES[args['status']]}"}
                rows.append(row)
        rows.sort(key=lambda r: r.pop("_order"))
        return rows

    def reputation_history(self, org: str) -> list[dict]:
        contract, deployment = self._connected()
        logs = self._events(contract.events.ReputationChanged,
                            {"organization": deployment["organizations"][org]})
        return [self._row(log) | {"chain_report_id": log["args"]["reportId"], "previous": log["args"]["previousValue"],
                                  "new": log["args"]["newValue"], "reason": log["args"]["reason"]} for log in logs]

    def health(self) -> dict:
        try:
            _, deployment = self._connected()
        except PlatformError as exc:
            return {"available": False, "message": exc.message}
        return {"available": True, "contract": deployment["address"], "chain_id": deployment["chainId"],
                "block": self._w3.eth.block_number}
