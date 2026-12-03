"""Shared runtime of the CLI commands: settings, database, readable errors."""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from typing import NoReturn

import typer
from pydantic import ValidationError
from tortoise import Tortoise
from tortoise.exceptions import DoesNotExist

from h42pki.config import Settings, get_settings
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.errors import H42Error
from h42pki.server.lock import server_stopped
from h42pki.services import ProfileService
from h42pki.services.database import Purpose, prepare_schema

# Recorded in the audit log for operations run on the container's command line.
CLI_ACTOR = "cli"


def fail(message: str, code: int = 1) -> NoReturn:
    """Print an error without a Python traceback and exit with a non-zero code."""
    typer.secho(f"error: {message}", err=True, fg=typer.colors.RED)
    raise typer.Exit(code)


def print_table(columns: Sequence[str], rows: Sequence[Sequence[str]]) -> None:
    widths = [max(len(row[i]) for row in [columns, *rows]) for i in range(len(columns))]
    for row in [columns, *rows]:
        line = "  ".join(value.ljust(width) for value, width in zip(row, widths, strict=True))
        typer.echo(line.rstrip())


def validation_message(exc: ValidationError) -> str:
    # hide_input_in_errors / no `input`: submitted values (secrets) are never printed.
    return "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'value'}: {error['msg']}"
        for error in exc.errors(include_input=False)
    )


def load_settings() -> Settings:
    try:
        return get_settings()
    except ValidationError as exc:
        fail(f"invalid configuration: {validation_message(exc)}", code=2)


async def _with_database[T](
    settings: Settings, operation: Callable[[Settings], Awaitable[T]], purpose: Purpose
) -> T:
    """Same database as the server: schema checked (ADR-0023), built-in profiles prepared."""
    ensure_sqlite_directory(settings.database_url)
    await Tortoise.init(config=tortoise_config(settings))
    try:
        if purpose is not Purpose.INSPECT:
            await prepare_schema(settings, purpose, actor=CLI_ACTOR)
            await ProfileService().sync_builtin()
        return await operation(settings)
    finally:
        await Tortoise.close_connections()


def run[T](
    operation: Callable[[Settings], Awaitable[T]],
    *,
    purpose: Purpose = Purpose.COMMAND,
    exclusive: str | None = None,
) -> T:
    """Run an async operation against the database, turning business errors into messages.

    ``purpose``: an existing database is only migrated by ``db upgrade`` (and the server).
    ``exclusive``: the command (as typed) needs the server stopped: it holds the server lock.
    """
    settings = load_settings()
    try:
        if exclusive is not None:
            with server_stopped(settings.database_url, exclusive):
                return asyncio.run(_with_database(settings, operation, purpose))
        return asyncio.run(_with_database(settings, operation, purpose))
    except H42Error as exc:
        fail(exc.detail)
    except DoesNotExist:
        fail("not found")
