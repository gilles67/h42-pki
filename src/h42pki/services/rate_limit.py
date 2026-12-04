"""In-process rate limiter and memory lockouts (ADR-0021).

Counters live in the server process and are lost at restart (accepted). Limits are ``hot``
settings, passed on every call. Memory stays bounded: idle entries are purged, and past
``max_keys`` the oldest entries are evicted.

An exceeded limit is audited **once per period and per key** (``ratelimit.exceeded``), never once
per refused request. Keys are addresses, account names or identifiers: never a secret.
"""

import logging
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from h42pki.core.rate_limit import LockoutState, TokenBucket, retry_after_seconds
from h42pki.errors import RateLimited
from h42pki.models import AuditLog

log = logging.getLogger(__name__)

SYSTEM_ACTOR = "system"
DEFAULT_MAX_KEYS = 50_000


class Category(StrEnum):
    """What is counted; the key says for whom."""

    ADMIN_AUTH_FAILURE = "admin.auth_failure"  # per address
    EST_AUTH = "est.auth"  # per address
    EST_LOCKOUT = "est.lockout"  # per unknown user name (memory lockout)
    SCEP_OPERATION = "scep.operation"  # per address
    SCEP_LOCKOUT = "scep.lockout"  # per unknown challenge ID (memory lockout)
    ACME_NEW_ACCOUNT = "acme.new_account"  # per address
    ACME_NEW_ORDER = "acme.new_order"  # per account
    ACME_FAILED_VALIDATION = "acme.failed_validation"  # per account
    OCSP_NONCE = "ocsp.nonce"  # per address


@dataclass(frozen=True)
class Limit:
    """``capacity`` events per ``period`` seconds."""

    capacity: int
    period: float

    @classmethod
    def per_minute(cls, capacity: int) -> "Limit":
        return cls(capacity, 60.0)

    @classmethod
    def per_hour(cls, capacity: int) -> "Limit":
        return cls(capacity, 3600.0)


@dataclass
class _Entry:
    bucket: TokenBucket
    limit: Limit
    audited_until: float = 0.0


@dataclass
class _MemoryLockout:
    state: LockoutState = field(default_factory=LockoutState)


@dataclass(frozen=True)
class Exceeded:
    """A refusal: when to retry, and whether this refusal must be audited."""

    retry_after: int
    audit: bool


class RateLimiter:
    """Token buckets per ``(category, key)``, plus lockouts of unknown identifiers."""

    def __init__(
        self,
        *,
        max_keys: int = DEFAULT_MAX_KEYS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_keys = max_keys
        self._clock = clock
        self._entries: OrderedDict[tuple[str, str], _Entry] = OrderedDict()
        self._lockouts: OrderedDict[tuple[str, str], _MemoryLockout] = OrderedDict()

    # --- token buckets -----------------------------------------------------------------------

    def _entry(self, category: str, key: str, limit: Limit, now: float) -> _Entry:
        index = (category, key)
        entry = self._entries.get(index)
        if entry is None:
            if len(self._entries) >= self._max_keys:
                self._make_room(now)
            entry = _Entry(TokenBucket.full(limit.capacity, now), limit)
            self._entries[index] = entry
        else:
            self._entries.move_to_end(index)
            if entry.limit != limit:  # a hot setting changed (B64)
                entry.bucket.resize(
                    (entry.limit.capacity, entry.limit.period), (limit.capacity, limit.period), now
                )
                entry.limit = limit
        return entry

    def hit(self, category: str, key: str, limit: Limit) -> Exceeded | None:
        """Count one event; None when allowed, else how long to wait."""
        now = self._clock()
        entry = self._entry(category, key, limit, now)
        delay = entry.bucket.take(limit.capacity, limit.period, now)
        if delay is None:
            return None
        audit = now >= entry.audited_until
        if audit:
            entry.audited_until = now + limit.period
        return Exceeded(retry_after_seconds(delay), audit)

    def blocked(self, category: str, key: str, limit: Limit) -> Exceeded | None:
        """Whether the bucket is empty, without counting anything (failures counted elsewhere)."""
        now = self._clock()
        entry = self._entries.get((category, key))
        if entry is None:
            return None
        probe = TokenBucket(entry.bucket.tokens, entry.bucket.updated)
        delay = probe.take(limit.capacity, limit.period, now)
        if delay is None:
            return None
        audit = now >= entry.audited_until
        if audit:
            entry.audited_until = now + limit.period
        return Exceeded(retry_after_seconds(delay), audit)

    async def check(self, category: str, key: str, limit: Limit, *, what: str) -> None:
        """Count one event; beyond the limit, raise :class:`RateLimited` (audited once a period)."""
        exceeded = self.hit(category, key, limit)
        if exceeded is not None:
            await self.refuse(category, key, limit, exceeded, what=what)

    async def refuse(
        self, category: str, key: str, limit: Limit, exceeded: Exceeded, *, what: str
    ) -> None:
        """Audit ``exceeded`` if needed, then raise :class:`RateLimited`."""
        await self.audit_exceeded(category, key, limit, exceeded)
        raise RateLimited(f"too many {what}, retry later", exceeded.retry_after)

    async def audit_exceeded(
        self, category: str, key: str, limit: Limit, exceeded: Exceeded
    ) -> None:
        if not exceeded.audit:
            return
        log.warning(
            "rate limit exceeded: %s for %s (%d per %ds)",
            category,
            key,
            limit.capacity,
            int(limit.period),
        )
        await AuditLog.record(
            actor=SYSTEM_ACTOR,
            action="ratelimit.exceeded",
            object_type="rate_limit",
            object_id=f"{category}:{key}"[:128],
            details={
                "category": str(category),
                "key": key,
                "capacity": limit.capacity,
                "period_seconds": int(limit.period),
            },
        )

    def reset(self, category: str, key: str) -> None:
        self._entries.pop((category, key), None)

    # --- memory lockouts (identifiers that do not exist in the database) ---------------------

    def lockout(self, category: str, key: str) -> LockoutState:
        entry = self._lockouts.get((category, key))
        return entry.state if entry is not None else LockoutState()

    def set_lockout(self, category: str, key: str, state: LockoutState) -> None:
        index = (category, key)
        if index not in self._lockouts and len(self._lockouts) >= self._max_keys:
            self._purge_lockouts(datetime.now(UTC))
            while len(self._lockouts) >= self._max_keys:
                self._lockouts.popitem(last=False)
        self._lockouts[index] = _MemoryLockout(state)
        self._lockouts.move_to_end(index)

    def clear_lockout(self, category: str, key: str) -> None:
        self._lockouts.pop((category, key), None)

    # --- housekeeping ------------------------------------------------------------------------

    def _make_room(self, now: float) -> None:
        self.purge_buckets(now)
        while len(self._entries) >= self._max_keys:
            self._entries.popitem(last=False)

    def purge_buckets(self, now: float | None = None) -> int:
        """Drop full buckets: they carry no information."""
        now = self._clock() if now is None else now
        idle = [
            index
            for index, entry in self._entries.items()
            if entry.bucket.is_full(entry.limit.capacity, entry.limit.period, now)
            and now >= entry.audited_until
        ]
        for index in idle:
            del self._entries[index]
        return len(idle)

    def _purge_lockouts(self, now: datetime, horizon: timedelta = timedelta(hours=24)) -> int:
        stale = [
            index
            for index, entry in self._lockouts.items()
            if not entry.state.is_locked(now)
            and (entry.state.last_failure_at is None or now - entry.state.last_failure_at > horizon)
        ]
        for index in stale:
            del self._lockouts[index]
        return len(stale)

    def purge(self) -> int:
        """Periodic purge (task ``ratelimit``); the number of entries dropped."""
        return self.purge_buckets() + self._purge_lockouts(datetime.now(UTC))

    def __len__(self) -> int:
        return len(self._entries) + len(self._lockouts)

    # --- read-out ----------------------------------------------------------------------------

    def snapshot(self) -> list[dict[str, Any]]:
        """Active entries, for troubleshooting (``GET /api/v1/rate-limits``)."""
        now = self._clock()
        wall = datetime.now(UTC)
        items: list[dict[str, Any]] = []
        for (category, key), entry in self._entries.items():
            limit = entry.limit
            if entry.bucket.is_full(limit.capacity, limit.period, now):
                continue
            probe = TokenBucket(entry.bucket.tokens, entry.bucket.updated)
            delay = probe.take(limit.capacity, limit.period, now)
            items.append(
                {
                    "category": category,
                    "key": key,
                    "capacity": limit.capacity,
                    "period_seconds": int(limit.period),
                    "remaining": int(probe.tokens) + (1 if delay is None else 0),
                    "retry_after": retry_after_seconds(delay) if delay is not None else None,
                    "locked_until": None,
                }
            )
        for (category, key), lockout in self._lockouts.items():
            if lockout.state.is_locked(wall):
                items.append(
                    {
                        "category": category,
                        "key": key,
                        "capacity": None,
                        "period_seconds": None,
                        "remaining": 0,
                        "retry_after": None,
                        "locked_until": lockout.state.locked_until,
                    }
                )
        return items
