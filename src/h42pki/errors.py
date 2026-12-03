"""Typed business errors.

They carry an HTTP status and title so that the API layer can render them as
``application/problem+json`` (RFC 9457) without this module depending on FastAPI.
Messages must never contain secrets.
"""

from typing import ClassVar


class H42Error(Exception):
    """Base class of business errors."""

    status_code: ClassVar[int] = 500
    title: ClassVar[str] = "Internal Server Error"
    headers: ClassVar[dict[str, str]] = {}

    def __init__(self, detail: str) -> None:
        super().__init__(detail)
        self.detail = detail

    def response_headers(self) -> dict[str, str]:
        """Headers of the HTTP answer: the class headers, plus any computed per instance."""
        return dict(self.headers)


class Unauthorized(H42Error):
    """Bearer token missing or not accepted (the message never says why)."""

    status_code = 401
    title = "Unauthorized"
    headers: ClassVar[dict[str, str]] = {
        "WWW-Authenticate": "Bearer",
        "Cache-Control": "no-store",
    }


class NotFound(H42Error):
    status_code = 404
    title = "Not Found"


class Conflict(H42Error):
    status_code = 409
    title = "Conflict"


class Unprocessable(H42Error):
    status_code = 422
    title = "Unprocessable Content"


class InvalidRequest(Unprocessable):
    """The request is well-formed but violates a domain rule (base of the core errors)."""


class ServiceUnavailable(H42Error):
    """The service cannot work right now (e.g. no active certificate authority)."""

    status_code = 503
    title = "Service Unavailable"


class MissingPassphrase(ServiceUnavailable):
    """The CA passphrase is not configured, so private keys cannot be used."""

    title = "Key Store Unavailable"


class NoActiveAuthority(ServiceUnavailable):
    title = "No Active Certificate Authority"


class LabModeInProduction(Conflict):
    """acme.insecure_skip_validation is refused in production, written or found (ADR-0020)."""

    title = "Lab Mode Refused In Production"

    def __init__(self) -> None:
        super().__init__(
            "acme.insecure_skip_validation declares every ACME challenge valid without checking "
            "it: it is refused when H42_PKI_ENVIRONMENT is production "
            "(h42pki config unset acme.insecure_skip_validation)"
        )


class RevocationNeedsListener(Conflict):
    """A CA with CRL or OCSP cannot run without any listener (idle mode, ADR-0017)."""

    title = "Revocation Services Need A Listener"

    def __init__(self, name: str) -> None:
        super().__init__(
            f"the CA {name!r} has CRL or OCSP enabled, so it cannot run in idle mode: "
            "enable H42_PKI_HTTP_ENABLED (or H42_PKI_HTTPS_ENABLED); a root meant to stay offline "
            "is created without --crl and --ocsp"
        )


class Forbidden(H42Error):
    """Understood and authenticated, but refused (disabled profile, rejected request)."""

    status_code = 403
    title = "Forbidden"


class RateLimited(H42Error):
    """Too many requests for one key (address, account): ``Retry-After`` says when to retry."""

    status_code = 429
    title = "Too Many Requests"

    def __init__(self, detail: str, retry_after: int) -> None:
        super().__init__(detail)
        self.retry_after = retry_after

    def response_headers(self) -> dict[str, str]:
        return {**self.headers, "Retry-After": str(self.retry_after), "Cache-Control": "no-store"}


class PayloadTooLarge(H42Error):
    """The request body is larger than ``server.max_request_bytes``."""

    status_code = 413
    title = "Content Too Large"


class SchemaMismatch(ServiceUnavailable):
    """The database schema does not match the code: newer, created before migrations, or behind
    the code where only an explicit upgrade may migrate it (ADR-0023)."""

    title = "Database Schema Mismatch"


class MigrationFailed(ServiceUnavailable):
    """A migration failed: it was rolled back, the message names the backup to restore."""

    title = "Migration Failed"


class ServerRunning(Conflict):
    """The exclusive lock of `h42pki serve` is held: the command needs the server stopped."""

    title = "Server Running"


class WrongPassphrase(ServiceUnavailable):
    """The configured passphrase does not open the keys of this database."""

    title = "Wrong Passphrase"
