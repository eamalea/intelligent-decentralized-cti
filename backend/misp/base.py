"""Interface commune aux deux adaptateurs MISP."""
from __future__ import annotations

from abc import ABC, abstractmethod

from pymisp import MISPEvent


class MispClient(ABC):
    """Les événements renvoyés sont normalisés par ``mapping.normalize_event``."""

    mode: str

    @abstractmethod
    def health(self) -> dict:
        """{"available": bool, "mode": str, ...} ; ne lève jamais d'exception."""

    @abstractmethod
    def create_event(self, event: MISPEvent) -> dict: ...

    @abstractmethod
    def get_event(self, event_id: str) -> dict:
        """Lève NotFound si l'événement n'existe pas."""

    @abstractmethod
    def find_events(self, value: str) -> list[str]:
        """Identifiants des événements dont un attribut vaut exactement ``value``."""

    @abstractmethod
    def search_iocs(self, values: list[str]) -> dict[str, list[str]]:
        """Pour chaque valeur déjà enregistrée, les identifiants d'événements qui la contiennent."""

    @abstractmethod
    def get_canonical(self, event_id: str) -> bytes | None:
        """Représentation canonique jointe à l'événement, pour la vérification d'intégrité."""
