"""Adaptateur PyMISP vers une instance MISP réelle."""
from __future__ import annotations

import threading
import warnings

import requests
from pymisp import MISPEvent, PyMISP
from pymisp.exceptions import PyMISPError

from ..errors import MispAuthError, MispError, MispUnavailable, NotFound, PlatformError
from .base import MispClient
from .mapping import CANONICAL_SUFFIX, decode_attachment, normalize_event

BATCH = 100


class RealMispClient(MispClient):
    mode = "real"

    def __init__(self, url: str, api_key: str, verify_ssl: bool = True, timeout: float = 20) -> None:
        self._url, self._key, self._ssl, self._timeout = url, api_key, verify_ssl, timeout
        self._api: PyMISP | None = None
        self._lock = threading.RLock()
        if not verify_ssl:
            warnings.filterwarnings("ignore", message="Unverified HTTPS request")

    # ---------------------------------------------------------------- appels
    @staticmethod
    def _error(message: str, status: int | None = None) -> PlatformError:
        low = message.lower()
        if status in (401, 403) or "authentication failed" in low or "authorization" in low or "api key" in low:
            return MispAuthError("MISP refuse la clé d'API : vérifier MISP_API_KEY et les droits de l'utilisateur.")
        if status == 404:
            return NotFound("Événement MISP introuvable.")
        return MispError(f"MISP a refusé l'opération : {message[:300]}")

    def _connect(self) -> PyMISP:
        """Connexion à la demande : l'API démarre même si MISP n'est pas encore prêt."""
        with self._lock:
            if self._api is None:
                # PyMISP masque la cause d'un échec ; un premier appel direct la distingue.
                try:
                    probe = requests.get(f"{self._url.rstrip('/')}/servers/getVersion", verify=self._ssl,
                                         timeout=self._timeout, allow_redirects=False,
                                         headers={"Authorization": self._key, "Accept": "application/json"})
                except requests.RequestException as exc:
                    raise MispUnavailable(f"MISP injoignable à l'adresse {self._url} "
                                          f"({type(exc).__name__}).") from exc
                target = probe.headers.get("Location", "")
                if probe.is_redirect and "login" not in target:
                    raise MispUnavailable(f"MISP redirige vers {target} : corriger MISP_URL.")
                if probe.status_code in (302, 401, 403):
                    raise self._error("authentication failed", 403)
                if probe.status_code != 200:
                    raise MispUnavailable(f"MISP répond avec le code {probe.status_code}.")
                self._api = self._run(lambda: PyMISP(self._url, self._key, ssl=self._ssl, timeout=self._timeout,
                                                     tool="cti-platform"))
            return self._api

    def _run(self, call):
        try:
            response = call()
        except requests.RequestException as exc:
            self._api = None
            raise MispUnavailable(f"MISP injoignable ({type(exc).__name__}).") from exc
        except PyMISPError as exc:
            raise self._error(str(exc)) from exc
        if isinstance(response, dict) and "errors" in response:
            errors = response["errors"]
            status = errors[0] if isinstance(errors, (tuple, list)) and isinstance(errors[0], int) else None
            raise self._error(str(errors), status)
        return response

    # ------------------------------------------------------------- interface
    def health(self) -> dict:
        try:
            version = self._run(lambda: self._connect().misp_instance_version)
        except PlatformError as exc:
            return {"available": False, "mode": self.mode, "message": exc.message}
        return {"available": True, "mode": self.mode, "url": self._url, "version": version.get("version")}

    def create_event(self, event: MISPEvent) -> dict:
        api = self._connect()
        created = self._run(lambda: api.add_event(event))
        return self.get_event(created["Event"]["id"])

    def get_event(self, event_id: str) -> dict:
        api = self._connect()
        return normalize_event(self._run(lambda: api.get_event(event_id)))

    def find_events(self, value: str) -> list[str]:
        return self.search_iocs([value]).get(value, [])

    def search_iocs(self, values: list[str]) -> dict[str, list[str]]:
        api = self._connect()
        wanted, found = sorted(set(values)), {}
        for start in range(0, len(wanted), BATCH):
            batch = wanted[start:start + BATCH]
            response = self._run(lambda: api.search(controller="attributes", value=batch))
            for attribute in response.get("Attribute", []):
                # restSearch peut élargir la recherche (jokers) : on garde l'égalité stricte.
                if attribute["value"] in batch:
                    events = found.setdefault(attribute["value"], [])
                    if str(attribute["event_id"]) not in events:
                        events.append(str(attribute["event_id"]))
        return found

    def get_canonical(self, event_id: str) -> bytes | None:
        api = self._connect()
        response = self._run(lambda: api.search(controller="attributes", eventid=event_id,
                                                type_attribute="attachment", with_attachments=True))
        for attribute in response.get("Attribute", []):
            if attribute["value"].endswith(CANONICAL_SUFFIX):
                return decode_attachment(attribute.get("data"))
        return None
