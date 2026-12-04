"""services.rate_limit: buckets per key, audit once per period, bounded memory (ADR-0021)."""

from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient

from h42pki.core.rate_limit import LockoutState
from h42pki.errors import RateLimited
from h42pki.models import AuditLog
from h42pki.services.rate_limit import Category, Limit, RateLimiter


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


LIMIT = Limit(2, 60.0)


async def test_check_refuses_beyond_the_limit_with_retry_after(client: AsyncClient) -> None:
    clock = Clock()
    limiter = RateLimiter(clock=clock)
    for _ in range(2):
        await limiter.check(Category.EST_AUTH, "192.0.2.1", LIMIT, what="attempts")

    with pytest.raises(RateLimited) as caught:
        await limiter.check(Category.EST_AUTH, "192.0.2.1", LIMIT, what="attempts")

    assert caught.value.retry_after == 30
    assert caught.value.response_headers()["Retry-After"] == "30"
    # Another key is not affected.
    await limiter.check(Category.EST_AUTH, "192.0.2.2", LIMIT, what="attempts")


async def test_audited_once_per_period_and_key(client: AsyncClient) -> None:
    clock = Clock()
    limiter = RateLimiter(clock=clock)
    for _ in range(2):
        limiter.hit(Category.OCSP_NONCE, "192.0.2.1", LIMIT)

    for _ in range(5):
        with pytest.raises(RateLimited):
            await limiter.check(Category.OCSP_NONCE, "192.0.2.1", LIMIT, what="requests")
    assert await AuditLog.filter(action="ratelimit.exceeded").count() == 1

    clock.now += 61.0
    for _ in range(3):
        try:
            await limiter.check(Category.OCSP_NONCE, "192.0.2.1", LIMIT, what="requests")
        except RateLimited:
            pass
    entries = await AuditLog.filter(action="ratelimit.exceeded").order_by("created_at")
    assert len(entries) == 2
    assert entries[0].object_id == "ocsp.nonce:192.0.2.1"
    assert entries[0].details == {
        "category": "ocsp.nonce",
        "key": "192.0.2.1",
        "capacity": 2,
        "period_seconds": 60,
    }


def test_blocked_does_not_count() -> None:
    limiter = RateLimiter(clock=Clock())

    assert limiter.blocked(Category.ACME_FAILED_VALIDATION, "acct", LIMIT) is None
    limiter.hit(Category.ACME_FAILED_VALIDATION, "acct", LIMIT)
    assert limiter.blocked(Category.ACME_FAILED_VALIDATION, "acct", LIMIT) is None
    limiter.hit(Category.ACME_FAILED_VALIDATION, "acct", LIMIT)

    blocked = limiter.blocked(Category.ACME_FAILED_VALIDATION, "acct", LIMIT)
    assert blocked is not None and blocked.retry_after == 30
    assert limiter.blocked(Category.ACME_FAILED_VALIDATION, "acct", LIMIT) is not None


def test_purge_drops_idle_entries() -> None:
    clock = Clock()
    limiter = RateLimiter(clock=clock)
    limiter.hit(Category.EST_AUTH, "a", LIMIT)
    limiter.hit(Category.EST_AUTH, "b", LIMIT)

    clock.now += 10.0
    assert limiter.purge() == 0
    clock.now += 60.0
    assert limiter.purge() == 2
    assert len(limiter) == 0


def test_memory_is_bounded() -> None:
    clock = Clock()
    limiter = RateLimiter(max_keys=3, clock=clock)
    for key in "abcde":
        limiter.hit(Category.EST_AUTH, key, LIMIT)

    assert len(limiter) == 3
    # The oldest were evicted: "a" starts again with a full bucket.
    keys = {item["key"] for item in limiter.snapshot()}
    assert keys == {"c", "d", "e"}


def test_memory_lockouts() -> None:
    limiter = RateLimiter(max_keys=2)
    now = datetime.now(UTC)
    locked = LockoutState(5, now, now + timedelta(minutes=15))
    limiter.set_lockout(Category.EST_LOCKOUT, "ghost", locked)

    assert limiter.lockout(Category.EST_LOCKOUT, "ghost").is_locked(now)
    assert limiter.lockout(Category.EST_LOCKOUT, "other") == LockoutState()
    snapshot = limiter.snapshot()
    assert snapshot[0]["key"] == "ghost" and snapshot[0]["locked_until"] == locked.locked_until

    limiter.clear_lockout(Category.EST_LOCKOUT, "ghost")
    assert not limiter.lockout(Category.EST_LOCKOUT, "ghost").is_locked(now)


def test_snapshot_shows_remaining_and_retry_after() -> None:
    limiter = RateLimiter(clock=Clock())
    limiter.hit(Category.ACME_NEW_ORDER, "acct", LIMIT)

    [item] = limiter.snapshot()
    assert item["remaining"] == 1 and item["retry_after"] is None

    limiter.hit(Category.ACME_NEW_ORDER, "acct", LIMIT)
    [item] = limiter.snapshot()
    assert item["remaining"] == 0 and item["retry_after"] == 30


async def test_regression_B64_limit_restored_after_being_lowered(client: AsyncClient) -> None:
    """acme.new_orders_per_hour set to 1, then unset: the key is not refused for 36 s."""
    clock = Clock()
    limiter = RateLimiter(clock=clock)
    low, normal = Limit(1, 3600.0), Limit(100, 3600.0)
    await limiter.check(Category.ACME_NEW_ORDER, "account", low, what="orders")
    with pytest.raises(RateLimited):
        await limiter.check(Category.ACME_NEW_ORDER, "account", low, what="orders")

    clock.now += 1.0
    for _ in range(99):
        await limiter.check(Category.ACME_NEW_ORDER, "account", normal, what="orders")

    with pytest.raises(RateLimited):  # 100 events in the hour: the limit itself
        await limiter.check(Category.ACME_NEW_ORDER, "account", normal, what="orders")
