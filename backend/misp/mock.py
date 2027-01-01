"""MISP simulé : même interface, mêmes objets PyMISP, stockage dans un fichier JSON local."""
from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from pymisp import MISPEvent

from ..errors import NotFound
from .base import MispClient
from .mapping import CANONICAL_SUFFIX, decode_attachment, normalize_event


class MockMispClient(MispClient):
    mode = "mock"

    def __init__(self, path: Path | None = None) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._events: dict[str, dict] = {}
        if path and path.exists():
            self._events = json.loads(path.read_text("utf-8"))

    def _save(self) -> None:
        if self._path:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._path.with_suffix(".tmp")
            temporary.write_text(json.dumps(self._events, ensure_ascii=False, indent=1), "utf-8")
            os.replace(temporary, self._path)

    def _raw(self, event_id: str) -> dict:
        try:
            return self._events[str(event_id)]
        except KeyError:
            raise NotFound(f"Événement MISP {event_id} introuvable.") from None

    def health(self) -> dict:
        return {"available": True, "mode": self.mode, "events": len(self._events)}

    def create_event(self, event: MISPEvent) -> dict:
        with self._lock:
            event_id = str(max(map(int, self._events), default=0) + 1)
            self._events[event_id] = json.loads(event.to_json()) | {"id": event_id}
            self._save()
            return self.get_event(event_id)

    def get_event(self, event_id: str) -> dict:
        with self._lock:
            return normalize_event(self._raw(event_id))

    def find_events(self, value: str) -> list[str]:
        return self.search_iocs([value]).get(value, [])

    def search_iocs(self, values: list[str]) -> dict[str, list[str]]:
        wanted, found = set(values), {}
        with self._lock:
            for event_id, event in self._events.items():
                for value in {a["value"] for a in event.get("Attribute", [])} & wanted:
                    found.setdefault(value, []).append(event_id)
        return found

    def get_canonical(self, event_id: str) -> bytes | None:
        with self._lock:
            for attribute in self._raw(event_id).get("Attribute", []):
                if attribute["type"] == "attachment" and attribute["value"].endswith(CANONICAL_SUFFIX):
                    return decode_attachment(attribute.get("data"))
        return None
