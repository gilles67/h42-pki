"""`h42pki passphrase change`: new CA passphrase, server stopped (ADR-0023)."""

from pathlib import Path
from typing import Annotated

import typer

from h42pki.cli._runtime import CLI_ACTOR, fail, load_settings, run
from h42pki.config import Settings
from h42pki.core.backups import BackupKind
from h42pki.errors import H42Error
from h42pki.keystore import KEY_OPERATIONS_REQUIREMENT, SoftwareKeyStore
from h42pki.services.backup import create_backup, require_database_file
from h42pki.services.passphrase import (
    PassphraseChanged,
    change_passphrase,
    check_new_passphrase,
    check_passphrase,
)
from h42pki.services.schema import current_version

app = typer.Typer(help="The passphrase that encrypts the keys of the CA.", no_args_is_help=True)

NEXT_STEPS = """\
next steps:
  1. replace the secret of the container, for example:
       podman secret rm h42_pki_ca_passphrase
       podman secret create h42_pki_ca_passphrase NEW-PASSPHRASE-FILE
  2. start the container again with it: the old passphrase no longer starts the server.
earlier backups, the pre-passphrase one included, still open with the OLD passphrase: if it
has leaked, destroy them (docs/runbook.md)."""


def _new_passphrase(path: Path | None) -> str:
    if path is not None:
        # Read as the server reads a secret file (config.py): white space around it is dropped.
        return path.read_text(encoding="utf-8").strip()
    value: str = typer.prompt("New passphrase", hide_input=True, confirmation_prompt=True, err=True)
    return value


@app.command()
def change(
    new_passphrase_file: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            dir_okay=False,
            help="File holding the new passphrase (else: asked twice, without echo).",
        ),
    ] = None,
) -> None:
    """Re-encrypt every key and sealed secret under a new passphrase, server stopped.

    The current passphrase comes from the environment (secret h42_pki_ca_passphrase, or
    H42_PKI_CA_PASSPHRASE). One transaction: everything is checked with the new passphrase
    before the commit, otherwise nothing changes. A backup is made first.
    """
    settings = load_settings()
    if settings.ca_passphrase is None:
        fail(KEY_OPERATIONS_REQUIREMENT)
    current = settings.ca_passphrase
    new = _new_passphrase(new_passphrase_file)
    try:
        check_new_passphrase(current.get_secret_value(), new)
        database = require_database_file(settings.database_url)
    except H42Error as exc:
        fail(exc.detail)
    old_store = SoftwareKeyStore(current)
    new_store = SoftwareKeyStore(type(current)(new))

    async def operation(settings: Settings) -> tuple[Path, PassphraseChanged]:
        await check_passphrase(old_store)  # before the backup: nothing to do with a wrong one
        backup = await create_backup(
            database,
            BackupKind.PRE_PASSPHRASE,
            version=await current_version(),
            actor=CLI_ACTOR,
        )
        return backup.path, await change_passphrase(old_store, new_store, actor=CLI_ACTOR)

    command = "passphrase change --new-passphrase-file FILE"
    backup, changed = run(operation, exclusive=command)
    counts = ", ".join(f"{name} {count}" for name, count in changed.counts.items())
    typer.echo(f"passphrase changed; re-encrypted: {counts}")
    typer.echo(f"the database before the change is kept in {backup} (OLD passphrase)")
    typer.secho(NEXT_STEPS, err=True, fg=typer.colors.YELLOW)
