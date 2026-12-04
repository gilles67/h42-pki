"""`h42pki acme account list|show|deactivate` (ADR-0020)."""

import asyncio
from pathlib import Path

import pytest
from click.testing import Result
from tortoise import Tortoise
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, Settings, get_settings
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.models import AccountStatus, AcmeAccount
from h42pki.services.schema import apply_migrations
from tests.cli_helpers import plain

runner = CliRunner()


@pytest.fixture
def account_id(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> str:
    """A CLI database holding one ACME account."""
    database = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{database.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()

    async def create() -> str:
        settings = get_settings()
        ensure_sqlite_directory(settings.database_url)
        await Tortoise.init(config=tortoise_config(settings))
        await apply_migrations()  # a CLI database: migrated, as the CLI expects
        account = await AcmeAccount.create(
            jwk={"kty": "EC"}, jwk_thumbprint="thumb", contact=["mailto:a@example.test"]
        )
        await Tortoise.close_connections()
        return str(account.id)

    return asyncio.run(create())


def invoke(*args: str) -> Result:
    result = runner.invoke(app, list(args))
    assert "Traceback" not in plain(result)
    return result


def test_cli_accounts(account_id: str) -> None:
    listing = invoke("acme", "account", "list")
    shown = invoke("acme", "account", "show", account_id)
    deactivated = invoke("acme", "account", "deactivate", account_id)
    again = invoke("acme", "account", "show", account_id)
    missing = invoke("acme", "account", "show", "00000000-0000-0000-0000-000000000000")

    assert account_id in plain(listing) and "mailto:a@example.test" in plain(listing)
    assert "EC (thumbprint thumb)" in plain(shown) and "valid" in plain(shown)
    assert AccountStatus.DEACTIVATED.value in plain(deactivated)
    assert "deactivated" in plain(again)
    assert missing.exit_code == 1


def test_cli_eab_keys(account_id: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from tests.conftest import TEST_PASSPHRASE

    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", TEST_PASSPHRASE)
    get_settings.cache_clear()
    created = invoke("acme", "eab", "create", "--description", "fleet", "--reusable")
    both = invoke("acme", "eab", "create", "--reusable", "--max-uses", "2")
    lines = dict(line.split(maxsplit=1) for line in plain(created, "stdout").splitlines() if line)
    kid, key = lines["kid"], lines["hmac_key"]
    listing = invoke("acme", "eab", "list")
    shown = invoke("acme", "eab", "show", kid)
    disabled = invoke("acme", "eab", "disable", kid)
    deleted = invoke("acme", "eab", "delete", kid)

    assert created.exit_code == 0 and "shown this one time" in plain(created, "stderr")
    assert f"--eab.kid {kid}" in plain(created, "stderr") and key not in plain(created, "stderr")
    assert "--eab-hmac-key" in plain(created, "stderr")
    assert both.exit_code == 2
    assert kid in plain(listing) and key not in plain(listing) and "0/unlimited" in plain(listing)
    assert "fleet" in plain(shown) and key not in plain(shown)
    assert "disabled" in plain(disabled)
    assert deleted.exit_code == 0
    assert invoke("acme", "eab", "show", kid).exit_code == 1


async def test_regression_B70_kid_never_starts_with_a_dash(client: object) -> None:
    """A base64url kid could start with "-": `acme eab show -Ab…` (or lego --eab.kid) took it
    for an option. Kids are hexadecimal now."""
    from h42pki.keystore import get_keystore
    from h42pki.services.acme.eab import EabService
    from tests.conftest import TEST_PASSPHRASE

    keystore = get_keystore(Settings(ca_passphrase=TEST_PASSPHRASE))
    kids = [(await EabService(keystore).create(actor="t")).kid for _ in range(64)]

    assert all(kid[0] != "-" and set(kid) <= set("0123456789abcdef") for kid in kids)
    assert len(set(kids)) == 64 and {len(kid) for kid in kids} == {32}
