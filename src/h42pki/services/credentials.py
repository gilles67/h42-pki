"""Usable and consumed credentials with a limited number of uses: SCEP challenges (ADR-0019) and
ACME external account binding keys (ADR-0020)."""

from datetime import UTC, datetime

from h42pki.errors import Conflict
from h42pki.models import CredentialStatus, EnrollmentCredential


def is_usable(credential: EnrollmentCredential, now: datetime) -> bool:
    """Active, not expired and not exhausted."""
    return (
        credential.status is CredentialStatus.ACTIVE
        and (credential.expires_at is None or credential.expires_at > now)
        and (credential.max_uses is None or credential.use_count < credential.max_uses)
    )


async def consume_use(credential: EnrollmentCredential, what: str) -> int:
    """One use, by a conditional update (a concurrent use loses): the new count, or Conflict.

    Called inside the transaction that records what the credential allowed.
    """
    updated = await EnrollmentCredential.filter(
        id=credential.id, use_count=credential.use_count
    ).update(use_count=credential.use_count + 1, last_used_at=datetime.now(UTC))
    if not updated:
        raise Conflict(f"the {what} was used concurrently")
    if credential.max_uses is not None and credential.use_count + 1 > credential.max_uses:
        raise Conflict(f"the {what} is exhausted")  # pragma: no cover - checked before
    return credential.use_count + 1
