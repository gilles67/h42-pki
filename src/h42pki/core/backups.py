"""Backup files of the database: names and rotation (pure, ADR-0023).

``<kind>-<UTC time>[-<schema version>].sqlite3`` in ``<database folder>/backups``. Only automatic
and pre-migration backups are rotated; the others are removed by hand.
"""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

EXTENSION = ".sqlite3"
_STAMP = "%Y%m%dT%H%M%S"


class BackupKind(StrEnum):
    MANUAL = "h42pki"  # h42pki backup
    AUTO = "auto"  # periodic task, rotated by backup.keep
    PRE_MIGRATION = "pre-migration"  # before applying migrations, rotated by its own setting
    PRE_RESTORE = "pre-restore"  # the database replaced by h42pki restore
    PRE_PASSPHRASE = "pre-passphrase"  # noqa: S105 - a file name prefix; before h42pki passphrase change (old passphrase!)


_NAME = re.compile(
    r"^(?P<kind>" + "|".join(re.escape(kind.value) for kind in BackupKind) + r")"
    r"-(?P<stamp>\d{8}T\d{6})\.(?P<millis>\d{3})Z(?:-(?P<version>[A-Za-z0-9_]+))?"
    + re.escape(EXTENSION)
    + "$"
)


@dataclass(frozen=True)
class BackupName:
    name: str
    kind: BackupKind
    created_at: datetime
    version: str | None  # schema version of the copy, when known


def backup_name(kind: BackupKind, now: datetime, version: str | None) -> str:
    """File name of a backup made at ``now`` (UTC, to the millisecond)."""
    now = now.astimezone(UTC)
    stamp = f"{now.strftime(_STAMP)}.{now.microsecond // 1000:03d}Z"
    suffix = f"-{version}" if version else ""
    return f"{kind.value}-{stamp}{suffix}{EXTENSION}"


def parse_backup_name(name: str) -> BackupName | None:
    """The parts of a backup file name, None for any other file."""
    match = _NAME.match(name)
    if match is None:
        return None
    created = datetime.strptime(match["stamp"], _STAMP).replace(
        tzinfo=UTC, microsecond=int(match["millis"]) * 1000
    )
    return BackupName(name, BackupKind(match["kind"]), created, match["version"])


def backups_to_delete(names: list[str], kind: BackupKind, keep: int) -> list[str]:
    """Backups of ``kind`` beyond the ``keep`` most recent ones; other files are never listed."""
    parsed = [backup for name in names if (backup := parse_backup_name(name)) is not None]
    own = sorted(
        (backup for backup in parsed if backup.kind is kind),
        key=lambda backup: backup.created_at,
        reverse=True,
    )
    return [backup.name for backup in own[keep:]]
