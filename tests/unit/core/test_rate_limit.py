"""core.rate_limit: token buckets and lockouts (ADR-0021)."""

from datetime import UTC, datetime, timedelta

import pytest

from h42pki.core.rate_limit import LockoutState, TokenBucket, retry_after_seconds

T0 = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)
QUARTER = timedelta(minutes=15)


def test_bucket_allows_capacity_then_refuses() -> None:
    bucket = TokenBucket.full(3, 0.0)

    assert [bucket.take(3, 60.0, 0.0) for _ in range(3)] == [None, None, None]
    delay = bucket.take(3, 60.0, 0.0)

    assert delay == pytest.approx(20.0)  # one token every 60 / 3 seconds


def test_bucket_refills_over_time() -> None:
    bucket = TokenBucket.full(2, 0.0)
    bucket.take(2, 60.0, 0.0)
    bucket.take(2, 60.0, 0.0)

    assert bucket.take(2, 60.0, 10.0) == pytest.approx(20.0)
    assert bucket.take(2, 60.0, 30.0) is None
    assert bucket.is_full(2, 60.0, 90.0)
    assert not bucket.is_full(2, 60.0, 31.0)


def test_bucket_follows_a_new_limit() -> None:
    bucket = TokenBucket.full(10, 0.0)
    for _ in range(5):
        bucket.take(10, 60.0, 0.0)

    # The limit drops to 2 (hot setting): the bucket is capped at once.
    assert bucket.take(2, 60.0, 1.0) is None
    assert bucket.take(2, 60.0, 1.0) is None
    assert bucket.take(2, 60.0, 1.0) is not None


def test_regression_B64_raised_limit_gives_the_new_room_at_once() -> None:
    bucket = TokenBucket.full(1, 0.0)
    assert bucket.take(1, 3600.0, 0.0) is None  # exhausted under 1 per hour

    bucket.resize((1, 3600.0), (100, 3600.0), 1.0)  # back to 100 per hour

    assert all(bucket.take(100, 3600.0, 1.0) is None for _ in range(99))
    assert bucket.take(100, 3600.0, 1.0) is not None  # the event already counted stays counted


def test_lowered_limit_keeps_what_was_used() -> None:
    bucket = TokenBucket.full(10, 0.0)
    for _ in range(5):
        bucket.take(10, 60.0, 0.0)

    bucket.resize((10, 60.0), (3, 60.0), 0.0)  # 5 used is beyond 3: refused until refilled

    assert bucket.take(3, 60.0, 0.0) is not None
    assert bucket.take(3, 60.0, 20.0) is None  # one token back after 60 / 3 seconds


def test_resize_to_the_same_limit_changes_nothing() -> None:
    bucket = TokenBucket.full(2, 0.0)
    bucket.take(2, 60.0, 0.0)

    bucket.resize((2, 60.0), (2, 60.0), 0.0)

    assert bucket.tokens == 1.0


@pytest.mark.parametrize(("capacity", "period"), [(0, 60.0), (1, 0.0)])
def test_bucket_refuses_a_meaningless_limit(capacity: int, period: float) -> None:
    with pytest.raises(ValueError):
        TokenBucket.full(1, 0.0).take(capacity, period, 0.0)


@pytest.mark.parametrize(("delay", "expected"), [(0.01, 1), (1.0, 1), (1.2, 2), (59.9, 60)])
def test_retry_after_is_whole_seconds(delay: float, expected: int) -> None:
    assert retry_after_seconds(delay) == expected


def _fail(state: LockoutState, now: datetime, threshold: int = 3) -> LockoutState:
    return state.register_failure(threshold=threshold, duration=QUARTER, now=now)


def test_lockout_after_threshold() -> None:
    state = LockoutState()
    for minute in range(2):
        state = _fail(state, T0 + timedelta(minutes=minute))
        assert not state.is_locked(T0 + timedelta(minutes=minute))

    before = state
    state = _fail(state, T0 + timedelta(minutes=2))

    assert state.failures == 3
    assert state.locked_until == T0 + timedelta(minutes=2) + QUARTER
    assert state.newly_locked(before, T0 + timedelta(minutes=2))
    assert state.is_locked(T0 + timedelta(minutes=16))
    assert not state.is_locked(T0 + timedelta(minutes=17))


def test_lockout_is_released_and_starts_again_from_zero() -> None:
    state = LockoutState()
    for _ in range(3):
        state = _fail(state, T0)
    after = T0 + QUARTER + timedelta(seconds=1)

    state = _fail(state, after)

    assert state.failures == 1 and not state.is_locked(after)


def test_old_failures_are_forgotten() -> None:
    state = _fail(_fail(LockoutState(), T0), T0 + timedelta(minutes=1))

    state = _fail(state, T0 + timedelta(minutes=30))

    assert state.failures == 1


def test_a_failure_while_locked_keeps_the_end() -> None:
    state = LockoutState()
    for _ in range(3):
        state = _fail(state, T0)

    again = _fail(state, T0 + timedelta(minutes=5))

    assert again.locked_until == state.locked_until
    assert not again.newly_locked(state, T0 + timedelta(minutes=5))


def test_lockout_refuses_a_meaningless_policy() -> None:
    with pytest.raises(ValueError):
        LockoutState().register_failure(threshold=0, duration=QUARTER, now=T0)
