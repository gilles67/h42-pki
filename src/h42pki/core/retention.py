"""Retention dates of the cleanup task (pure, ADR-0023)."""

from datetime import datetime, timedelta


def cutoff(now: datetime, days: int) -> datetime:
    """Objects whose reference date is before this instant are older than ``days`` days."""
    return now - timedelta(days=days)


def older_than(reference: datetime | None, now: datetime, days: int) -> bool:
    """``reference`` is known and more than ``days`` days before ``now``."""
    return reference is not None and reference < cutoff(now, days)
