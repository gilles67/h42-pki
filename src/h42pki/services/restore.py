"""Restore a backup in place of the database, server stopped (ADR-0023).

The caller holds the server lock. Checks first (integrity, schema known to the code, the current
passphrase opens the CA keys of the backup), then a copy of the current database
(``pre-restore-…``), then an atomic replacement of the file; its ``-wal`` / ``-shm`` belong to the
replaced database and are removed.
"""

import asyncio
import os
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from h42pki.core.backups import BackupKind, backup_name
from h42pki.keystore import KeyStore
from h42pki.services.backup import (
    BackupFailed,
    Verification,
    VersionCheck,
    backups_directory,
    copy_database,
    verify_backup,
)

SIDE_FILES = ("-wal", "-shm", "-journal")


class RestoreRefused(BackupFailed):
    title = "Restore Refused"


@dataclass(frozen=True)
class Restored:
    verification: Verification
    previous: Path | None  # copy of the replaced database
    previous_damaged: bool  # it failed its integrity check: copied as is


def _side(path: Path, suffix: str) -> Path:
    return path.with_name(path.name + suffix)


def _save_current(database: Path) -> tuple[Path | None, bool]:
    """Copy of the database about to be replaced: consistent if it can, raw if it is damaged."""
    if not database.exists():
        return None, False
    target = backups_directory(database) / backup_name(
        BackupKind.PRE_RESTORE, datetime.now(UTC), None
    )
    try:
        copy_database(database, target)
        return target, False
    except Exception:  # damaged (the reason to restore): keep its files as they are
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(database, target)
        os.chmod(target, 0o600)
        for suffix in SIDE_FILES:
            if _side(database, suffix).exists():
                shutil.copyfile(_side(database, suffix), _side(target, suffix))
                os.chmod(_side(target, suffix), 0o600)
        return target, True


def _same_file(backup: Path, database: Path) -> bool:
    return database.exists() and os.path.samefile(backup, database)


def _replace(database: Path, backup: Path) -> None:
    database.parent.mkdir(parents=True, exist_ok=True)
    staging = _side(database, ".restore-tmp")
    staging.unlink(missing_ok=True)
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as out, backup.open("rb") as source:
        shutil.copyfileobj(source, out)
        out.flush()
        os.fsync(out.fileno())
    for suffix in SIDE_FILES:
        _side(database, suffix).unlink(missing_ok=True)
    os.replace(staging, database)


async def restore_backup(
    database: Path, backup: Path, keystore: KeyStore, code: list[str]
) -> Restored:
    """Check ``backup``, save the current database, put the backup in its place."""
    if await asyncio.to_thread(_same_file, backup, database):
        raise RestoreRefused("the backup is the database itself")
    verification = await verify_backup(backup, keystore, code)
    problems = verification.problems()
    if problems:
        raise RestoreRefused("; ".join(problems))
    previous, damaged = await asyncio.to_thread(_save_current, database)
    await asyncio.to_thread(_replace, database, backup)
    return Restored(verification, previous, damaged)


def needs_migration(restored: Restored) -> bool:
    return restored.verification.version_check is VersionCheck.OLDER
