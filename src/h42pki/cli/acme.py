"""`h42pki acme …`: ACME accounts and external account binding keys (ADR-0020)."""

from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

import typer

from h42pki.cli._runtime import CLI_ACTOR, fail, print_table, run
from h42pki.config import Settings
from h42pki.keystore import get_keystore
from h42pki.models import AcmeAccount, AcmeOrder, CredentialStatus, EnrollmentCredential
from h42pki.services.acme.accounts import AccountService, eab_kid_of
from h42pki.services.acme.context import origin
from h42pki.services.acme.eab import MAX_EXPIRES_IN_HOURS, CreatedEab, EabService
from h42pki.services.credentials import is_usable
from h42pki.services.settings import SettingsService

app = typer.Typer(help="ACME (RFC 8555).", no_args_is_help=True)
account_app = typer.Typer(help="ACME accounts.", no_args_is_help=True)
app.add_typer(account_app, name="account")

IdArgument = Annotated[UUID, typer.Argument(metavar="ID", help="Account id.")]


@account_app.command("list")
def list_accounts() -> None:
    """List the ACME accounts, most recent first."""

    async def operation(settings: Settings) -> list[tuple[AcmeAccount, int]]:
        return [
            (a, await AcmeOrder.filter(account_id=a.id).count())
            for a in await AccountService.list()
        ]

    print_table(
        ("ID", "STATUS", "ORDERS", "CONTACT", "CREATED"),
        [
            (
                str(account.id),
                account.status.value,
                str(orders),
                ",".join(account.contact) or "-",
                account.created_at.isoformat(timespec="seconds"),
            )
            for account, orders in run(operation)
        ],
    )


@account_app.command()
def show(account_id: IdArgument) -> None:
    """Show an account."""

    async def operation(settings: Settings) -> tuple[AcmeAccount, int, str | None]:
        account = await AccountService.get(account_id)
        orders = await AcmeOrder.filter(account_id=account.id).count()
        return account, orders, await eab_kid_of(account)

    account, orders, eab_kid = run(operation)
    rows = [
        ("ID", str(account.id)),
        ("Status", account.status.value),
        ("Contact", ", ".join(account.contact) or "-"),
        ("Key", f"{account.jwk.get('kty', '?')} (thumbprint {account.jwk_thumbprint})"),
        ("Orders", str(orders)),
        ("EAB key", eab_kid or "-"),
        ("Terms agreed", account.tos_agreed_at.isoformat() if account.tos_agreed_at else "-"),
        ("Created", account.created_at.isoformat(timespec="seconds")),
    ]
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        typer.echo(f"{label.ljust(width)}  {value}")


@account_app.command()
def deactivate(account_id: IdArgument) -> None:
    """Deactivate an account: it can no longer sign any request (final)."""

    async def operation(settings: Settings) -> AcmeAccount:
        return await AccountService().deactivate(account_id, actor=CLI_ACTOR)

    account = run(operation)
    typer.secho(f"ACME account {account.id} {account.status.value}.", fg="green")


# --- external account binding keys ------------------------------------------------------------

eab_app = typer.Typer(
    help="External account binding keys (acme.require_eab), shown once.", no_args_is_help=True
)
app.add_typer(eab_app, name="eab")
KidArgument = Annotated[str, typer.Argument(metavar="KID", help="Key identifier (kid).")]


def _uses(credential: EnrollmentCredential) -> str:
    limit = "unlimited" if credential.max_uses is None else str(credential.max_uses)
    return f"{credential.use_count}/{limit}"


def _status(credential: EnrollmentCredential) -> str:
    if credential.status is CredentialStatus.DISABLED:
        return "disabled"
    return "usable" if is_usable(credential, datetime.now(UTC)) else "spent"


def _when(value: datetime | None) -> str:
    return value.isoformat(timespec="seconds") if value is not None else "-"


@eab_app.command("create")
def eab_create(
    reusable: Annotated[
        bool, typer.Option("--reusable", help="No limit of accounts (a fleet of clients).")
    ] = False,
    max_uses: Annotated[
        int | None, typer.Option(min=1, help="Accounts allowed (default 1).")
    ] = None,
    expires_in_hours: Annotated[
        int | None, typer.Option(min=1, max=MAX_EXPIRES_IN_HOURS, help="Expiry, in hours.")
    ] = None,
    description: Annotated[str | None, typer.Option(help="Free text.")] = None,
) -> None:
    """Generate a key: kid and HMAC key on standard output, shown this one time."""
    if reusable and max_uses is not None:
        fail("--reusable and --max-uses exclude each other", code=2)

    async def operation(settings: Settings) -> tuple[CreatedEab, str]:
        created = await EabService(get_keystore(settings)).create(
            max_uses=None if reusable else (max_uses or 1),
            expires_in_hours=expires_in_hours,
            description=description,
            actor=CLI_ACTOR,
        )
        acme = (await SettingsService().effective()).acme
        return created, origin(acme, settings) + "/acme/directory"

    created, directory = run(operation)
    typer.secho(
        f"EAB key {created.kid} created ({_uses(created.credential)} accounts), "
        "shown this one time:",
        fg="green",
        err=True,
    )
    typer.echo(f"kid      {created.kid}")
    typer.echo(f"hmac_key {created.hmac_key}")
    typer.echo(
        "\nFor example:\n"
        f"  lego run --server {directory} --eab --eab.kid {created.kid} "
        "--eab.hmac <hmac_key> ...\n"
        f"  certbot certonly --server {directory} --eab-kid {created.kid} "
        "--eab-hmac-key <hmac_key> ...",
        err=True,
    )


@eab_app.command("list")
def eab_list() -> None:
    """List the EAB keys (never the HMAC key)."""

    async def operation(settings: Settings) -> list[EnrollmentCredential]:
        return await EabService().list()

    print_table(
        ("KID", "STATUS", "USES", "EXPIRES", "DESCRIPTION"),
        [
            (c.identifier, _status(c), _uses(c), _when(c.expires_at), c.description or "-")
            for c in run(operation)
        ],
    )


@eab_app.command("show")
def eab_show(kid: KidArgument) -> None:
    """Show an EAB key (never the HMAC key)."""

    async def operation(settings: Settings) -> EnrollmentCredential:
        return await EabService().get(kid)

    credential = run(operation)
    rows = [
        ("KID", credential.identifier),
        ("Status", _status(credential)),
        ("Uses", _uses(credential)),
        ("Expires", _when(credential.expires_at)),
        ("Description", credential.description or "-"),
        ("Created", f"{_when(credential.created_at)} by {credential.created_by}"),
        ("Last used", _when(credential.last_used_at)),
    ]
    width = max(len(label) for label, _ in rows)
    for label, value in rows:
        typer.echo(f"{label.ljust(width)}  {value}")


def _eab_set(kid: str, status: CredentialStatus) -> None:
    async def operation(settings: Settings) -> EnrollmentCredential:
        return await EabService().set_status(kid, status, actor=CLI_ACTOR)

    credential = run(operation)
    typer.secho(f"EAB key {credential.identifier} {credential.status.value}.", fg="green")


@eab_app.command("disable")
def eab_disable(kid: KidArgument) -> None:
    """Disable an EAB key: no new account with it (existing accounts keep working)."""
    _eab_set(kid, CredentialStatus.DISABLED)


@eab_app.command("enable")
def eab_enable(kid: KidArgument) -> None:
    """Enable an EAB key again."""
    _eab_set(kid, CredentialStatus.ACTIVE)


@eab_app.command("delete")
def eab_delete(kid: KidArgument) -> None:
    """Delete an EAB key (the accounts opened with it keep working)."""

    async def operation(settings: Settings) -> None:
        await EabService().delete(kid, actor=CLI_ACTOR)

    run(operation)
    typer.secho(f"EAB key {kid} deleted.", fg="green")
