"""Erreurs métier, chacune associée à un code HTTP et à un code stable pour l'interface."""
from __future__ import annotations


class PlatformError(Exception):
    http_status = 500
    code = "internal_error"

    def __init__(self, message: str, **details: object) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


class InvalidRequest(PlatformError):
    http_status = 400
    code = "invalid_request"


class Unauthorized(PlatformError):
    http_status = 401
    code = "unauthorized"


class Forbidden(PlatformError):
    http_status = 403
    code = "forbidden"


class NotFound(PlatformError):
    http_status = 404
    code = "not_found"


class Conflict(PlatformError):
    http_status = 409
    code = "conflict"


class AnalysisUnavailable(PlatformError):
    http_status = 503
    code = "analysis_unavailable"


class MispError(PlatformError):
    """MISP a répondu, mais a refusé l'opération."""
    http_status = 502
    code = "misp_error"


class MispAuthError(MispError):
    code = "misp_auth_error"


class MispUnavailable(MispError):
    http_status = 503
    code = "misp_unavailable"


class BlockchainError(PlatformError):
    http_status = 502
    code = "blockchain_error"


class BlockchainUnavailable(BlockchainError):
    http_status = 503
    code = "blockchain_unavailable"
