"""Opening the database: schema checked and migrated before anything uses it (ADR-0023).

- ``SERVE`` (``h42pki serve``) and ``UPGRADE`` (``h42pki db upgrade``): pending migrations are
  applied after a ``pre-migration`` backup;
- ``COMMAND`` (any other command of the CLI): only an empty database is migrated (first
  ``authority init`` before the first start); a database behind the code is refused, the server or
  ``db upgrade`` migrates it with a backup.

A database newer than the code, or created before migrations, is always refused.
"""

import logging
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from h42pki.config import Settings
from h42pki.core.backups import BackupKind
from h42pki.db import MIGRATIONS_MODULE
from h42pki.errors import MigrationFailed, SchemaMismatch
from h42pki.models import AuditLog
from h42pki.services.backup import create_backup, database_file
from h42pki.services.schema import (
    LEGACY_MESSAGE,
    SchemaStatus,
    apply_migrations,
    newer_message,
    schema_status,
)

log = logging.getLogger(__name__)


class Purpose(StrEnum):
    SERVE = "serve"
    UPGRADE = "upgrade"
    COMMAND = "command"
    INSPECT = "inspect"  # db status, backup verify…: the schema is read, never changed


@dataclass(frozen=True)
class Prepared:
    status: SchemaStatus  # before
    applied: tuple[str, ...]
    backup: Path | None  # pre-migration backup


def behind_message(status: SchemaStatus) -> str:
    return (
        f"the database schema ({status.version}) is behind this version of h42-pki "
        f"(pending: {', '.join(status.pending)}): run `h42pki db upgrade`, or start the server, "
        "which migrates it after a backup"
    )


async def prepare_schema(
    settings: Settings,
    purpose: Purpose,
    *,
    actor: str,
    migrations_module: str = MIGRATIONS_MODULE,
) -> Prepared:
    """Check the schema of the open database and migrate it as ``purpose`` allows."""
    status = await schema_status(migrations_module)
    if status.legacy:
        raise SchemaMismatch(LEGACY_MESSAGE)
    if status.newer:
        raise SchemaMismatch(newer_message(status))
    if not status.pending:
        return Prepared(status, (), None)
    if not status.empty and purpose is Purpose.COMMAND:
        raise SchemaMismatch(behind_message(status))

    backup: Path | None = None
    database = database_file(settings.database_url)
    if not status.empty and database is not None:
        made = await create_backup(
            database, BackupKind.PRE_MIGRATION, version=status.version, actor=None
        )
        backup = made.path
        log.info("database saved to %s before migrating", backup)
    try:
        applied = await apply_migrations(
            migrations_module, progress=lambda name: log.info("applying migration %s", name)
        )
    except SchemaMismatch:
        raise
    except Exception as exc:
        restore = (
            f"; the database before the upgrade is saved in {backup} "
            "(h42pki restore, server stopped)"
            if backup is not None
            else ""
        )
        version = (await schema_status(migrations_module)).version or "no schema"
        raise MigrationFailed(
            f"a migration failed and was rolled back ({type(exc).__name__}: {exc}); the "
            f"database stays at {version}{restore}"
        ) from exc
    if not status.empty:
        await AuditLog.record(
            actor=actor,
            action="db.migrate",
            object_type="database",
            object_id=applied[-1],
            details={
                "from": status.version,
                "applied": applied,
                "backup": backup.name if backup is not None else None,
            },
        )
    return Prepared(status, tuple(applied), backup)
