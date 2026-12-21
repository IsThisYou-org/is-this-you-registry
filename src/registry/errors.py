"""API errors with the registry's stable error codes."""

from __future__ import annotations


class ApiError(Exception):
    """HTTP error returned as ``{"error": ..., "message": ...}``."""

    def __init__(self, status: int, error: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.error = error
        self.message = message

    def body(self) -> dict[str, str]:
        return {"error": self.error, "message": self.message}


def invalid_request(message: str) -> ApiError:
    return ApiError(400, "invalid_request", message)


def invalid_name(message: str) -> ApiError:
    return ApiError(400, "invalid_name", message)


def pow_invalid(message: str) -> ApiError:
    return ApiError(400, "pow_invalid", message)


def invalid_zone(message: str) -> ApiError:
    return ApiError(400, "invalid_zone", message)


def invalid_ns_set(message: str) -> ApiError:
    return ApiError(400, "invalid_ns_set", message)


def unsupported_algorithm(message: str) -> ApiError:
    return ApiError(400, "unsupported_algorithm", message)


def invalid_signature(message: str) -> ApiError:
    return ApiError(400, "invalid_signature", message)


def domain_reserved(message: str) -> ApiError:
    return ApiError(403, "domain_reserved", message)


def dnssec_verification_failed(message: str) -> ApiError:
    return ApiError(403, "dnssec_verification_failed", message)


def domain_not_found(message: str) -> ApiError:
    return ApiError(404, "domain_not_found", message)


def pow_replayed(message: str) -> ApiError:
    return ApiError(409, "pow_replayed", message)


def recovery_challenge_invalid(message: str) -> ApiError:
    return ApiError(400, "recovery_challenge_invalid", message)


def recovery_key_mismatch(message: str) -> ApiError:
    return ApiError(403, "recovery_key_mismatch", message)


def recovery_challenge_replayed(message: str) -> ApiError:
    return ApiError(409, "recovery_challenge_replayed", message)


def domain_unavailable(message: str) -> ApiError:
    return ApiError(409, "domain_unavailable", message)


def serial_not_advanced(message: str) -> ApiError:
    return ApiError(409, "serial_not_advanced", message)


def rate_limited(message: str) -> ApiError:
    return ApiError(429, "rate_limited", message)


def parent_update_failed(message: str) -> ApiError:
    return ApiError(503, "parent_update_failed", message)


def upstream_dns_unavailable(message: str) -> ApiError:
    return ApiError(503, "upstream_dns_unavailable", message)
