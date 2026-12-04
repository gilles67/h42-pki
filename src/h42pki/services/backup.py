"""Backups of the SQLite database (ADR-0023).

A backup is a consistent copy made by SQLite's online backup API, while the server writes: one
self-contained file (rollback journal, not WAL), mode 0600, checked by ``PRAGMA integrity_check``
before it gets its final name. The passphrase is never in it: the keys stay encrypted.
"""

import asyncio
import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path

from tortoise.backends.base.config_generator import expand_db_url

from h42pki.core.backups import BackupKind, backup_name, backups_to_delete, parse_backup_name
from h42pki.core.errors import InvalidPassphrase
from h42pki.errors import ServiceUnavailable
from h42pki.keystore import KeyStore
from h42pki.models import AuditLog

BACKUP_DIRECTORY = "backups"
SYSTEM_ACTOR = "system"  # automatic backups and their rotation
BUSY_TIMEOUT_SECONDS = 30.0


class BackupFailed(ServiceUnavailable):
    title = "Backup Failed"


def database_file(database_url: str) -> Path | None:
    """The SQLite file of ``database_url``; None for an in-memory database."""
    file_path = expand_db_url(database_url)["credentials"]["file_path"]
    return None if file_path == ":memory:" else Path(file_path)


def require_database_file(database_url: str) -> Path:
    path = database_file(database_url)
    if path is None:
        raise BackupFailed("an in-memory database has no file to back up or restore")
    return path


def backups_directory(database: Path) -> Path:
    return database.parent / BACKUP_DIRECTORY


def _read_only(path: Path) -> sqlite3.Connection:
    # immutable: a backup file is never written, and the query creates no -wal / -shm beside it.
    return sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)


def integrity(path: Path) -> str:
    """``ok``, or the first problem reported by ``PRAGMA integrity_check``."""
    try:
        with closing(_read_only(path)) as db:
            rows = db.execute("PRAGMA integrity_check").fetchall()
    except sqlite3.DatabaseError as exc:
        return f"not a readable SQLite database ({exc})"
    return "ok" if rows == [("ok",)] else str(rows[0][0])


def applied_migrations(path: Path) -> list[str] | None:
    """Migrations recorded in a database file, in order; None without migration table."""
    with closing(_read_only(path)) as db:
        try:
            rows = db.execute(
                "SELECT name FROM tortoise_migrations WHERE app = 'models' ORDER BY applied_at, id"
            ).fetchall()
        except sqlite3.OperationalError:
            return None
    return [row[0] for row in rows]


def copy_database(source: Path, target: Path) -> None:
    """Consistent copy of ``source`` to ``target`` (0600), checked before its final name."""
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    partial = target.with_name(target.name + ".partial")
    partial.unlink(missing_ok=True)
    os.close(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    try:
        with (
            closing(sqlite3.connect(source, timeout=BUSY_TIMEOUT_SECONDS)) as live,
            closing(sqlite3.connect(partial)) as copy,
        ):
            live.backup(copy)  # every page in one step, under one read transaction
            copy.execute("PRAGMA journal_mode = DELETE")  # one file, no -wal beside it
        problem = integrity(partial)
        if problem != "ok":
            raise BackupFailed(f"the copy failed its integrity check: {problem}")
        with partial.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(partial, target)
    finally:
        partial.unlink(missing_ok=True)


def _copy_checked(database: Path, target: Path) -> int:
    if not database.exists():
        raise BackupFailed(f"no database at {database}")
    copy_database(database, target)
    return target.stat().st_size


@dataclass(frozen=True)
class Backup:
    path: Path
    kind: BackupKind
    version: str | None
    size: int


async def create_backup(
    database: Path,
    kind: BackupKind,
    *,
    version: str | None,
    actor: str | None,
    output: Path | None = None,
) -> Backup:
    """Copy ``database`` into its backups folder (or ``output``); audited when ``actor`` is set.

    The pre-migration backup is audited after the migration (``db.migrate``), since the audit
    table may only be usable then.
    """
    path = output or backups_directory(database) / backup_name(kind, datetime.now(UTC), version)
    size = await asyncio.to_thread(_copy_checked, database, path)
    backup = Backup(path, kind, version, size)
    if actor is not None:
        await AuditLog.record(
            actor=actor,
            action="db.backup",
            object_type="database",
            object_id=kind.value,  # the file name can be longer than an object id (64)
            details={
                "file": path.name,
                "kind": kind.value,
                "size": backup.size,
                "schema_version": version,
            },
        )
    return backup


def rotate(database: Path, kind: BackupKind, keep: int) -> list[str]:
    """Delete the backups of ``kind`` beyond the ``keep`` most recent ones; names deleted."""
    directory = backups_directory(database)
    if not directory.is_dir():
        return []
    names = [entry.name for entry in directory.iterdir() if entry.is_file()]
    deleted = backups_to_delete(names, kind, keep)
    for name in deleted:
        (directory / name).unlink(missing_ok=True)
    return deleted


class VersionCheck(StrEnum):
    CURRENT = "current"
    OLDER = "older"  # migrated at the next start
    NEWER = "newer"  # written by a later version: refused
    NONE = "none"  # no migration table: empty, or created before migrations


def compare_versions(applied: list[str] | None, code: list[str]) -> VersionCheck:
    """Schema of a database file against the migrations of the code (applied in their order)."""
    if not applied:
        return VersionCheck.NONE
    if any(name not in code for name in applied):
        return VersionCheck.NEWER
    return VersionCheck.CURRENT if applied[-1] == code[-1] else VersionCheck.OLDER


@dataclass(frozen=True)
class Verification:
    """What `backup verify` and `restore` check, without changing the file."""

    integrity: str  # "ok" or the first problem
    applied: list[str] | None
    version_check: VersionCheck
    ca_keys: int  # software CA keys in the copy
    ca_keys_opened: int  # opened with the current passphrase

    @property
    def version(self) -> str | None:
        return self.applied[-1] if self.applied else None

    def problems(self) -> list[str]:
        found: list[str] = []
        if self.integrity != "ok":
            found.append(f"integrity check failed: {self.integrity}")
            return found
        if self.version_check is VersionCheck.NEWER:
            found.append(
                f"schema {self.version} is newer than this version of h42-pki: use the version "
                "that wrote it"
            )
        elif self.version_check is VersionCheck.NONE:
            found.append("no schema version: not an h42-pki database made with migrations")
        if self.ca_keys_opened < self.ca_keys:
            found.append(
                f"the current passphrase opens {self.ca_keys_opened} of the {self.ca_keys} CA "
                "keys: it is not the passphrase of this backup"
            )
        return found


def _ca_keys(path: Path) -> list[bytes]:
    with closing(_read_only(path)) as db:
        try:
            rows = db.execute(
                "SELECT encrypted_key FROM private_key WHERE backend = 'software' "
                "AND purpose = 'ca'"
            ).fetchall()
        except sqlite3.OperationalError:
            return []
    return [bytes(row[0]) for row in rows]


async def verify_backup(path: Path, keystore: KeyStore, code: list[str]) -> Verification:
    """Integrity, schema version against ``code``, CA keys opened with ``keystore``."""
    problem = await asyncio.to_thread(integrity, path)
    if problem != "ok":
        return Verification(problem, None, VersionCheck.NONE, 0, 0)
    applied = await asyncio.to_thread(applied_migrations, path)
    keys = await asyncio.to_thread(_ca_keys, path)
    opened = 0
    for encrypted in keys:
        try:
            await keystore.load(encrypted)
        except InvalidPassphrase:
            continue
        opened += 1
    return Verification("ok", applied, compare_versions(applied, code), len(keys), opened)


async def periodic_backup(database_url: str, *, now: datetime | None = None) -> Backup | None:
    """The automatic backup when the last one is ``backup.interval_hours`` old, then rotation.

    The age is read on the files, so a restart neither skips nor repeats a backup. Rotation runs
    on every pass: ``backup.keep`` automatic and ``backup.pre_migration_keep`` pre-migration
    backups; manual, pre-restore and pre-passphrase backups are never deleted.
    """
    from h42pki.services.schema import current_version
    from h42pki.services.settings import SettingsService

    database = database_file(database_url)
    if database is None:
        return None
    settings = (await SettingsService().effective()).backup
    now = now or datetime.now(UTC)
    made: Backup | None = None
    if settings.enabled and _due(database, now, settings.interval_hours):
        made = await create_backup(
            database, BackupKind.AUTO, version=await current_version(), actor=SYSTEM_ACTOR
        )
    deleted = [
        *await asyncio.to_thread(rotate, database, BackupKind.AUTO, settings.keep),
        *await asyncio.to_thread(
            rotate, database, BackupKind.PRE_MIGRATION, settings.pre_migration_keep
        ),
    ]
    if deleted:
        await AuditLog.record(
            actor=SYSTEM_ACTOR,
            action="db.backup.delete",
            object_type="database",
            object_id="backups",
            details={"deleted": deleted},
        )
    return made


def _due(database: Path, now: datetime, interval_hours: int) -> bool:
    folder = backups_directory(database)
    latest = max(
        (
            backup.created_at
            for entry in (folder.iterdir() if folder.is_dir() else [])
            if (backup := parse_backup_name(entry.name)) is not None
            and backup.kind is BackupKind.AUTO
        ),
        default=None,
    )
    return latest is None or now - latest >= timedelta(hours=interval_hours)
