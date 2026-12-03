"""Usable and consumed credentials with a limited number of uses: SCEP challenges (ADR-0019) and
ACME external account binding keys (ADR-0020); temporary lockout after repeated failures of EST
passwords and SCEP challenges (ADR-0021), stored on the credential."""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from h42pki.core.rate_limit import LockoutState
from h42pki.errors import Conflict
from h42pki.models import CredentialStatus, EnrollmentCredential

log = logging.getLogger(__name__)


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


@dataclass(frozen=True)
class LockoutPolicy:
    """``threshold`` failures within ``duration`` lock a credential for ``duration``."""

    threshold: int
    duration: timedelta

    @classmethod
    def minutes(cls, threshold: int, minutes: int) -> "LockoutPolicy":
        return cls(threshold, timedelta(minutes=minutes))


def lockout_state(credential: EnrollmentCredential) -> LockoutState:
    return LockoutState(
        credential.failed_attempts, credential.last_failure_at, credential.locked_until
    )


def is_locked(credential: EnrollmentCredential, now: datetime) -> bool:
    return lockout_state(credential).is_locked(now)


async def record_failure(
    credential: EnrollmentCredential, policy: LockoutPolicy, now: datetime
) -> bool:
    """One more failure, by a conditional update retried on a race; True if it locked now."""
    for _ in range(5):
        before = lockout_state(credential)
        after = before.register_failure(
            threshold=policy.threshold, duration=policy.duration, now=now
        )
        updated = await EnrollmentCredential.filter(
            id=credential.id, failed_attempts=credential.failed_attempts
        ).update(
            failed_attempts=after.failures,
            last_failure_at=after.last_failure_at,
            locked_until=after.locked_until,
        )
        if updated:
            credential.failed_attempts = after.failures
            credential.last_failure_at = after.last_failure_at
            credential.locked_until = after.locked_until
            return after.newly_locked(before, now)
        await credential.refresh_from_db(
            fields=["failed_attempts", "last_failure_at", "locked_until"]
        )
    log.warning("failure of %r not counted: too many concurrent updates", credential)
    return False


async def clear_failures(credential: EnrollmentCredential) -> None:
    """After a success, or an unlock: the counter starts again from zero."""
    if credential.failed_attempts or credential.locked_until is not None:
        await EnrollmentCredential.filter(id=credential.id).update(
            failed_attempts=0, last_failure_at=None, locked_until=None
        )
        credential.failed_attempts = 0
        credential.last_failure_at = None
        credential.locked_until = None


async def locked_credentials(now: datetime) -> list[EnrollmentCredential]:
    """EST accounts and SCEP challenges locked right now (``GET /api/v1/rate-limits``)."""
    return await EnrollmentCredential.filter(locked_until__gt=now).order_by("locked_until")
