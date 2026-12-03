"""`h42pki backup [--output PATH] | list | verify PATH` (ADR-0023).

A backup is made while the server runs (`podman exec … h42pki backup`). It holds the keys
encrypted by the passphrase, never the passphrase itself.
"""

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from h42pki.cli._runtime import CLI_ACTOR, fail, load_settings, print_table, run
from h42pki.config import Settings
from h42pki.core.backups import BackupKind, backup_name, parse_backup_name
from h42pki.errors import H42Error
from h42pki.keystore import KEY_OPERATIONS_REQUIREMENT, get_keystore
from h42pki.services.backup import (
    Backup,
    VersionCheck,
    applied_migrations,
    backups_directory,
    create_backup,
    require_database_file,
    verify_backup,
)
from h42pki.services.database import Purpose
from h42pki.services.schema import code_migrations, current_version

app = typer.Typer(
    help="Backups of the database: make one, list them, verify one.",
    invoke_without_command=True,
    no_args_is_help=False,
)

REMINDER = (
    "the passphrase is NOT in the backup: keep it separately, a backup cannot be restored "
    "without it"
)


@app.callback()
def backup(
    ctx: typer.Context,
    output: Annotated[
        Path | None,
        typer.Option(help="File or folder of the copy (default: the backups folder of the base)."),
    ] = None,
) -> None:
    """Back up the database now, while the server runs (consistent copy, mode 0600)."""
    if ctx.invoked_subcommand is not None:
        return
    settings = load_settings()
    try:
        database = require_database_file(settings.database_url)
    except H42Error as exc:
        fail(exc.detail)
    if not database.exists():
        fail(f"no database at {database}")

    async def operation(settings: Settings) -> Backup:
        version = await current_version()
        target = output
        if target is not None and target.is_dir():
            target = target / backup_name(BackupKind.MANUAL, datetime.now(UTC), version)
        return await create_backup(
            database, BackupKind.MANUAL, version=version, actor=CLI_ACTOR, output=target
        )

    made = run(operation, purpose=Purpose.INSPECT)
    typer.echo(
        f"backup: {made.path} ({made.size} bytes, schema {made.version or '-'}, integrity ok)"
    )
    typer.secho(REMINDER, err=True, fg=typer.colors.YELLOW)


@app.command("list")
def list_backups() -> None:
    """Backups in the backups folder of the database, most recent first."""
    settings = load_settings()
    try:
        folder = backups_directory(require_database_file(settings.database_url))
    except H42Error as exc:
        fail(exc.detail)
    names = (
        [backup for entry in folder.iterdir() if (backup := parse_backup_name(entry.name))]
        if folder.is_dir()
        else []
    )
    if not names:
        typer.echo(f"no backup in {folder}")
        return
    rows = []
    for item in sorted(names, key=lambda backup: backup.created_at, reverse=True):
        path = folder / item.name
        applied = applied_migrations(path)
        rows.append(
            (
                item.name,
                item.kind.value,
                item.created_at.isoformat(timespec="seconds"),
                str(path.stat().st_size),
                applied[-1] if applied else "-",
            )
        )
    print_table(("NAME", "KIND", "CREATED", "SIZE", "SCHEMA"), rows)


@app.command()
def verify(
    path: Annotated[Path, typer.Argument(help="Backup file.", exists=True, dir_okay=False)],
) -> None:
    """Integrity, schema version and CA keys opened with the current passphrase; changes nothing.

    Exit 1 if the backup cannot be restored by this version with this passphrase.
    """
    settings = load_settings()
    if settings.ca_passphrase is None:
        fail(KEY_OPERATIONS_REQUIREMENT)
    result = asyncio.run(verify_backup(path, get_keystore(settings), code_migrations()))
    typer.echo(f"integrity: {result.integrity}")
    if result.integrity == "ok":
        meaning = {
            VersionCheck.CURRENT: "current",
            VersionCheck.OLDER: "older: migrated at the next start after a restore",
            VersionCheck.NEWER: "newer than this version: refused",
            VersionCheck.NONE: "unknown",
        }[result.version_check]
        typer.echo(f"schema: {result.version or '-'} ({meaning})")
        opened = f"{result.ca_keys_opened}/{result.ca_keys}"
        typer.echo(f"CA keys opened with the current passphrase: {opened}")
    problems = result.problems()
    for problem in problems:
        typer.secho(f"error: {problem}", err=True, fg=typer.colors.RED)
    if problems:
        raise typer.Exit(1)
    typer.echo("the backup can be restored")
