"""`h42pki restore PATH`: a backup in place of the database, server stopped (ADR-0023)."""

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from tortoise import Tortoise

from h42pki.cli._runtime import CLI_ACTOR, fail, load_settings
from h42pki.config import Settings
from h42pki.db import tortoise_config
from h42pki.errors import H42Error
from h42pki.keystore import KEY_OPERATIONS_REQUIREMENT, get_keystore
from h42pki.models import AuditLog
from h42pki.server.lock import server_stopped
from h42pki.services.backup import require_database_file
from h42pki.services.restore import Restored, needs_migration, restore_backup
from h42pki.services.schema import code_migrations

AFTER_RESTORE = (
    "rate limits and lockouts kept in memory start from zero; certificates issued after the "
    "backup are unknown to the restored database (their serial numbers are not reused: they are "
    "random)"
)


async def _audit(settings: Settings, backup: Path, restored: Restored) -> None:
    """In the restored database, when its schema is the current one (else: at the migration)."""
    await Tortoise.init(config=tortoise_config(settings))
    try:
        await AuditLog.record(
            actor=CLI_ACTOR,
            action="db.restore",
            object_type="database",
            object_id="restore",
            details={
                "file": backup.name,
                "schema_version": restored.verification.version,
                "previous": restored.previous.name if restored.previous else None,
            },
        )
    finally:
        await Tortoise.close_connections()


def restore(
    path: Annotated[Path, typer.Argument(help="Backup file.", exists=True, dir_okay=False)],
) -> None:
    """Replace the database by a backup; the server must be stopped.

    Checked first: integrity, schema known to this version, CA keys opened with the current
    passphrase. The replaced database is kept as backups/pre-restore-<time>.sqlite3.
    """
    settings = load_settings()
    if settings.ca_passphrase is None:
        fail(KEY_OPERATIONS_REQUIREMENT)
    try:
        database = require_database_file(settings.database_url)
        with server_stopped(settings.database_url, f"restore {path}"):
            restored = asyncio.run(
                restore_backup(database, path, get_keystore(settings), code_migrations())
            )
            if not needs_migration(restored):
                asyncio.run(_audit(settings, path, restored))
    except H42Error as exc:
        fail(exc.detail)
    verification = restored.verification
    typer.echo(f"restored: {path} -> {database}")
    typer.echo(
        f"schema {verification.version}; CA keys opened: "
        f"{verification.ca_keys_opened}/{verification.ca_keys}"
    )
    if restored.previous is not None:
        state = " (damaged: copied as is)" if restored.previous_damaged else ""
        typer.echo(f"the replaced database is kept in {restored.previous}{state}")
    if needs_migration(restored):
        typer.echo("older schema: the server migrates it at its next start, after a backup")
    typer.secho(AFTER_RESTORE, err=True, fg=typer.colors.YELLOW)
