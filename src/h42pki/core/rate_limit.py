"""Rate limits and temporary lockouts: pure arithmetic, the clock is a parameter (ADR-0021).

- :class:`TokenBucket`: ``capacity`` requests per ``period`` seconds, refilled continuously.
  The limit is passed on every call, so a ``hot`` setting change applies at once.
- :class:`LockoutState`: failures of one identifier (EST account, SCEP challenge ID); at
  ``threshold`` failures within ``duration``, the identifier is locked for ``duration``, then
  released on its own.
"""

import math
from dataclasses import dataclass, replace
from datetime import datetime, timedelta


def retry_after_seconds(delay: float) -> int:
    """The ``Retry-After`` value of a delay: whole seconds, at least 1."""
    return max(1, math.ceil(delay))


@dataclass
class TokenBucket:
    """Mutable bucket; ``tokens`` is what was left at ``updated`` (a monotonic time)."""

    tokens: float
    updated: float

    @classmethod
    def full(cls, capacity: int, now: float) -> "TokenBucket":
        return cls(tokens=float(capacity), updated=now)

    def _refill(self, capacity: int, period: float, now: float) -> None:
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(float(capacity), self.tokens + elapsed * capacity / period)
        self.updated = now

    def take(self, capacity: int, period: float, now: float) -> float | None:
        """Take one token: None when allowed, else the delay (seconds) until the next token."""
        if capacity < 1 or period <= 0:
            raise ValueError("a rate limit needs a capacity >= 1 and a period > 0")
        self._refill(capacity, period, now)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return None
        return (1.0 - self.tokens) * period / capacity

    def resize(self, old: tuple[int, float], new: tuple[int, float], now: float) -> None:
        """Carry the bucket over to a changed limit ``(capacity, period)`` (B64).

        What was used under the old limit (refilled at its rate up to ``now``) stays used under
        the new one: raising a limit gives the new room at once, lowering it keeps the events
        already counted. Without this, an exhausted key kept its empty bucket after a limit was
        raised and stayed refused for one token at the new rate.
        """
        if old == new:
            return
        self._refill(old[0], old[1], now)
        used = max(0.0, old[0] - self.tokens)
        self.tokens = max(0.0, new[0] - used)

    def is_full(self, capacity: int, period: float, now: float) -> bool:
        """True when the bucket would be full at ``now``: the entry carries no information."""
        elapsed = max(0.0, now - self.updated)
        return self.tokens + elapsed * capacity / period >= capacity


@dataclass(frozen=True)
class LockoutState:
    """Failures of one identifier; stored in the database or in memory."""

    failures: int = 0
    last_failure_at: datetime | None = None
    locked_until: datetime | None = None

    def is_locked(self, now: datetime) -> bool:
        return self.locked_until is not None and now < self.locked_until

    def register_failure(
        self, *, threshold: int, duration: timedelta, now: datetime
    ) -> "LockoutState":
        """The state after one more failure at ``now``.

        Failures older than ``duration`` are forgotten, and so are those that led to a lock
        already over: a released identifier starts again from zero.
        """
        if threshold < 1 or duration <= timedelta(0):
            raise ValueError("a lockout needs a threshold >= 1 and a positive duration")
        failures = self.failures
        stale = self.last_failure_at is None or now - self.last_failure_at >= duration
        released = self.locked_until is not None and now >= self.locked_until
        if stale or released:
            failures = 0
        failures += 1
        locked_until = now + duration if failures >= threshold else None
        if self.is_locked(now):
            locked_until = self.locked_until
        return replace(self, failures=failures, last_failure_at=now, locked_until=locked_until)

    def newly_locked(self, before: "LockoutState", now: datetime) -> bool:
        """True when this state is locked and ``before`` was not."""
        return self.is_locked(now) and not before.is_locked(now)
