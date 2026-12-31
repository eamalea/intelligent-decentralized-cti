"""Référentiel CTI : MISP réel (PyMISP) ou simulé, derrière la même interface."""
from __future__ import annotations

from ..config import Settings
from .base import MispClient
from .mock import MockMispClient


def create_misp_client(settings: Settings) -> MispClient:
    if settings.misp_mode == "real":
        from .real import RealMispClient

        return RealMispClient(settings.misp_url, settings.misp_api_key, settings.misp_verify_ssl)
    return MockMispClient(settings.mock_misp_path)


__all__ = ["MispClient", "MockMispClient", "create_misp_client"]
