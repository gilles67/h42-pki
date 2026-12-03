"""Backup names, rotation and retention dates (ADR-0023)."""

from datetime import UTC, datetime, timedelta

from h42pki.core.backups import BackupKind, backup_name, backups_to_delete, parse_backup_name
from h42pki.core.retention import cutoff, older_than

NOW = datetime(2026, 12, 3, 21, 16, 54, 123456, tzinfo=UTC)


def test_name_round_trip() -> None:
    name = backup_name(BackupKind.PRE_MIGRATION, NOW, "0001_initial")
    parsed = parse_backup_name(name)

    assert name == "pre-migration-20261203T211654.123Z-0001_initial.sqlite3"
    assert parsed is not None and parsed.kind is BackupKind.PRE_MIGRATION
    assert parsed.created_at == NOW.replace(microsecond=123000)
    assert parsed.version == "0001_initial"


def test_name_without_version_and_foreign_files() -> None:
    name = backup_name(BackupKind.PRE_RESTORE, NOW, None)

    assert name == "pre-restore-20261203T211654.123Z.sqlite3"
    assert parse_backup_name(name) is not None
    for other in [
        "notes.txt",
        "auto-2026.sqlite3",
        "h42pki.sqlite3",
        "x-20261203T211654.123Z.sqlite3",
    ]:
        assert parse_backup_name(other) is None


def test_rotation_keeps_the_most_recent_of_one_kind_only() -> None:
    autos = [
        backup_name(BackupKind.AUTO, NOW - timedelta(days=d), "0001_initial") for d in range(5)
    ]
    others = [
        backup_name(BackupKind.PRE_MIGRATION, NOW - timedelta(days=30), "0001_initial"),
        backup_name(BackupKind.MANUAL, NOW - timedelta(days=60), "0001_initial"),
        "notes.txt",
    ]

    deleted = backups_to_delete([*reversed(autos), *others], BackupKind.AUTO, keep=2)

    assert sorted(deleted) == sorted(autos[2:])
    assert backups_to_delete(others, BackupKind.PRE_MIGRATION, keep=1) == []
    assert backups_to_delete(autos, BackupKind.AUTO, keep=10) == []


def test_retention_dates() -> None:
    assert cutoff(NOW, 30) == NOW - timedelta(days=30)
    assert older_than(NOW - timedelta(days=31), NOW, 30)
    assert not older_than(NOW - timedelta(days=29), NOW, 30)
    assert not older_than(None, NOW, 30)
