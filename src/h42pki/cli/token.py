"""`h42pki token …`: tokens of the admin API (ADR-0022).

Tokens are managed here only: no API route creates or revokes one. A new token is printed once,
alone on standard output; everything else goes to standard error.
"""

from datetime import UTC, datetime
from typing import Annotated

import typer

from h42pki.cli._runtime import CLI_ACTOR, print_table, run
from h42pki.config import Settings
from h42pki.core.admin_tokens import MAX_EXPIRES_IN_DAYS, Role
from h42pki.models import AdminToken
from h42pki.services.admin_tokens import AdminTokenService, token_state

app = typer.Typer(help="Tokens of the admin API.", no_args_is_help=True)

COLUMNS = ("NAME", "ROLE", "STATE", "PREFIX", "EXPIRES", "LAST USED")
NameArgument = Annotated[str, typer.Argument(metavar="NAME", help="Token name.")]


def _when(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value is not None else "-"


@app.command()
def create(
    name: Annotated[str, typer.Option(help="Unique name: who or what uses the token.")],
    role: Annotated[
        Role, typer.Option(case_sensitive=False, help="read, operator or admin (cumulative).")
    ],
    expires_in_days: Annotated[
        int | None,
        typer.Option(min=1, max=MAX_EXPIRES_IN_DAYS, help="Expiry, in days (default: never)."),
    ] = None,
) -> None:
    """Create a token, printed this one time only: store it at once."""

    async def operation(settings: Settings) -> tuple[AdminToken, str]:
        return await AdminTokenService().create(
            name, role, expires_in_days=expires_in_days, actor=CLI_ACTOR
        )

    token, clear = run(operation)
    expiry = f"expires {_when(token.expires_at)}" if token.expires_at else "never expires"
    typer.secho(
        f"Admin token {token.name!r} created (role {role.value}, {expiry}), shown this one time:",
        fg="green",
        err=True,
    )
    typer.echo(clear)


@app.command("list")
def list_tokens() -> None:
    """List the tokens (never the tokens themselves)."""

    async def operation(settings: Settings) -> list[AdminToken]:
        return await AdminTokenService().list()

    now = datetime.now(UTC)
    print_table(
        COLUMNS,
        [
            (
                t.name,
                Role(t.role).value,
                token_state(t, now),
                f"{t.prefix}…",
                _when(t.expires_at),
                _when(t.last_used_at),
            )
            for t in run(operation)
        ],
    )


@app.command()
def show(name: NameArgument) -> None:
    """Show a token (never the token itself)."""

    async def operation(settings: Settings) -> AdminToken:
        return await AdminTokenService().get(name)

    token = run(operation)
    rows = [
        ("Name", token.name),
        ("Role", Role(token.role).value),
        ("State", token_state(token, datetime.now(UTC))),
        ("Prefix", f"{token.prefix}…"),
        ("Created", f"{_when(token.created_at)} by {token.created_by}"),
        ("Expires", _when(token.expires_at)),
        ("Last used", _when(token.last_used_at)),
        ("Revoked", _when(token.revoked_at)),
    ]
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        typer.echo(f"{label.ljust(width)}  {value}")


@app.command()
def revoke(name: NameArgument) -> None:
    """Revoke a token at once and for good."""

    async def operation(settings: Settings) -> AdminToken:
        return await AdminTokenService().revoke(name, actor=CLI_ACTOR)

    token = run(operation)
    typer.secho(f"Admin token {token.name!r} revoked.", fg="green")
