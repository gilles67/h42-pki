"""`h42pki db status|upgrade`: schema of the database (ADR-0023)."""

import typer

from h42pki.cli._runtime import CLI_ACTOR, run
from h42pki.config import Settings
from h42pki.services.database import Purpose, prepare_schema
from h42pki.services.profiles import ProfileService
from h42pki.services.schema import LEGACY_MESSAGE, SchemaStatus, newer_message, schema_status

app = typer.Typer(help="Schema of the database: status and migrations.", no_args_is_help=True)


def _describe(status: SchemaStatus) -> tuple[bool, str]:
    """(nothing to do, description)."""
    if status.legacy:
        return False, LEGACY_MESSAGE
    if status.newer:
        return False, newer_message(status)
    if status.empty:
        return False, "empty: migrated by the first start or the first command"
    if status.pending:
        return False, (
            f"{len(status.pending)} pending migration(s): {', '.join(status.pending)} "
            "(h42pki db upgrade, or start the server: both make a backup first)"
        )
    return True, "up to date"


@app.command()
def status() -> None:
    """Schema version of the database and pending migrations; exit 1 if any action is needed."""

    async def operation(settings: Settings) -> SchemaStatus:
        return await schema_status()

    current = run(operation, purpose=Purpose.INSPECT)
    ok, description = _describe(current)
    typer.echo(f"schema version: {current.version or '-'} (code: {current.latest or '-'})")
    typer.echo(f"status: {description}")
    if not ok:
        raise typer.Exit(1)


@app.command()
def upgrade() -> None:
    """Apply the pending migrations after a backup, as the server does at start-up."""

    async def operation(settings: Settings) -> tuple[SchemaStatus, tuple[str, ...], str | None]:
        prepared = await prepare_schema(settings, Purpose.UPGRADE, actor=CLI_ACTOR)
        await ProfileService().sync_builtin()
        backup = str(prepared.backup) if prepared.backup is not None else None
        return prepared.status, prepared.applied, backup

    before, applied, backup = run(operation, purpose=Purpose.INSPECT, exclusive="db upgrade")
    if not applied:
        typer.echo(f"schema version: {before.version or '-'}: up to date, nothing to apply")
        return
    if backup is not None:
        typer.echo(f"backup of the database before the upgrade: {backup}")
    typer.echo(f"applied: {', '.join(applied)}")
    typer.echo(f"schema version: {applied[-1]}")
