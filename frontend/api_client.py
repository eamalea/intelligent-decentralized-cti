"""Client HTTP de l'interface : elle ne parle qu'à l'API, jamais aux modules internes."""
from __future__ import annotations

import requests


class ApiError(Exception):
    def __init__(self, status: int, message: str, details: dict | None = None) -> None:
        super().__init__(message)
        self.status, self.message, self.details = status, message, details or {}


class ApiClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url, self.api_key = base_url.rstrip("/"), api_key

    def _request(self, method: str, path: str, body: dict | None = None):
        try:
            response = requests.request(method, self.base_url + path, json=body, timeout=120,
                                        headers={"X-API-Key": self.api_key})
        except requests.RequestException as exc:
            raise ApiError(0, f"API injoignable à l'adresse {self.base_url}.") from exc
        try:
            data = response.json()
        except ValueError:
            data = {}
        if response.ok:
            return data
        if response.status_code == 422:
            fields = ", ".join(str(e["loc"][-1]) for e in data.get("detail", []))
            raise ApiError(422, f"Champs invalides : {fields}.")
        raise ApiError(response.status_code, data.get("message", f"Erreur {response.status_code}."), data.get("details"))

    def get(self, path: str):
        return self._request("GET", path)

    def post(self, path: str, body: dict | None = None):
        return self._request("POST", path, body or {})
