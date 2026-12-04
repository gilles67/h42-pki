"""Expiry of the CA certificate against authority.expiry_warning_days (lot 7c)."""

from datetime import UTC, datetime, timedelta

import pytest

from h42pki.core.validity import ca_expiry

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("left", "state", "days"),
    [
        (timedelta(days=400), "ok", 400),
        (timedelta(days=180), "ok", 180),  # exactly the threshold: not yet
        (timedelta(days=179, hours=23), "expiring", 179),
        (timedelta(hours=5), "expiring", 0),
        (timedelta(0), "expired", 0),
        (-timedelta(days=3), "expired", -3),
    ],
)
def test_threshold(left: timedelta, state: str, days: int) -> None:
    expiry = ca_expiry(NOW + left, NOW, 180)

    assert (expiry.state, expiry.days_left) == (state, days)


def test_messages() -> None:
    far = ca_expiry(NOW + timedelta(days=400), NOW, 180)
    soon = ca_expiry(NOW + timedelta(days=90, hours=1), NOW, 180)
    over = ca_expiry(NOW - timedelta(days=1), NOW, 180)

    assert far.message() is None
    assert soon.message() == (
        "the CA certificate expires in 90 days (2027-03-04): prepare a new CA "
        "(docs/runbook.md, section 12)"
    )
    assert over.message() == (
        "the CA certificate has expired (2026-12-03): nothing can be issued any more"
    )
