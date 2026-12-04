"""Validity bounds and windows (single source of truth, also used by the API and the CLI)."""

import math
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

from h42pki.core.errors import InvalidValidity

# Single source of truth, also used by the API request schema.
DEFAULT_CA_VALIDITY_DAYS = 3650
MIN_VALIDITY_DAYS = 1
MAX_VALIDITY_DAYS = 10950  # 30 years
# not_before is backdated to tolerate relying parties whose clock is slightly behind.
CLOCK_SKEW = timedelta(minutes=5)


def check_validity_days(validity_days: int) -> None:
    if not MIN_VALIDITY_DAYS <= validity_days <= MAX_VALIDITY_DAYS:
        raise InvalidValidity(
            f"validity_days must be between {MIN_VALIDITY_DAYS} and {MAX_VALIDITY_DAYS}"
        )


def validity_window(now: datetime, validity_days: int) -> tuple[datetime, datetime]:
    """``(not_before, not_after)`` for a certificate issued at ``now``.

    X.509 encodes times to the second, so ``now`` is truncated: the stored values then equal
    the certificate's, and ``not_after - not_before`` is exactly ``validity_days``.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("now must be a timezone-aware datetime")  # B17
    check_validity_days(validity_days)
    not_before = now.astimezone(UTC).replace(microsecond=0) - CLOCK_SKEW
    return not_before, not_before + timedelta(days=validity_days)


# --- expiry of the CA certificate (lot 7c) ------------------------------------------------------


@dataclass(frozen=True)
class CaExpiry:
    """Where the certificate of the local CA stands against authority.expiry_warning_days."""

    not_after: datetime
    days_left: int  # whole days, rounded down; negative once expired
    state: Literal["ok", "expiring", "expired"]

    def message(self) -> str | None:
        """The warning to show, or None while the certificate is far from its end."""
        end = self.not_after.date().isoformat()
        if self.state == "expired":
            return f"the CA certificate has expired ({end}): nothing can be issued any more"
        if self.state == "expiring":
            return (
                f"the CA certificate expires in {self.days_left} days ({end}): prepare a new CA "
                "(docs/runbook.md, section 12)"
            )
        return None


def ca_expiry(not_after: datetime, now: datetime, warning_days: int) -> CaExpiry:
    left = not_after - now
    days = math.floor(left / timedelta(days=1))
    if left <= timedelta(0):
        return CaExpiry(not_after, days, "expired")
    if left < timedelta(days=warning_days):
        return CaExpiry(not_after, days, "expiring")
    return CaExpiry(not_after, days, "ok")
