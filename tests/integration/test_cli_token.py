"""`h42pki token create|list|show|revoke` (ADR-0022)."""

import asyncio
from pathlib import Path

import pytest
from click.testing import Result
from tortoise import Tortoise
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.db import tortoise_config
from h42pki.models import AdminToken, AuditLog
from tests.cli_helpers import plain

runner = CliRunner()


@pytest.fixture(autouse=True)
def database(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    database = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{database.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()


def invoke(*args: str) -> Result:
    result = runner.invoke(app, list(args))
    assert "Traceback" not in plain(result)
    return result


def stored() -> tuple[list[AdminToken], list[AuditLog]]:
    async def read() -> tuple[list[AdminToken], list[AuditLog]]:
        await Tortoise.init(config=tortoise_config(get_settings()))
        try:
            return await AdminToken.all(), await AuditLog.filter(object_type="admin_token")
        finally:
            await Tortoise.close_connections()

    return asyncio.run(read())


def test_create_prints_the_token_alone_once() -> None:
    created = invoke("token", "create", "--name", "ci", "--role", "operator")

    assert created.exit_code == 0, plain(created)
    token = created.stdout.strip()
    assert token.startswith("h42adm_") and len(token) == 50 and "\n" not in token
    assert "shown this one time" in created.stderr
    [record], audits = stored()
    assert record.token_hash != token and token not in record.token_hash
    assert record.prefix == token[:13]
    listing = invoke("token", "list")
    shown = invoke("token", "show", "ci")
    for output in (plain(listing), plain(shown)):
        assert token not in output and token[:13] in output
    assert "operator" in plain(shown) and "active" in plain(shown) and "by cli" in plain(shown)
    assert [a.action for a in audits] == ["admin.token.create"]
    assert token not in str(audits[0].details)


def test_revoke_and_errors() -> None:
    invoke("token", "create", "--name", "ci", "--role", "read", "--expires-in-days", "30")

    duplicate = invoke("token", "create", "--name", "ci", "--role", "admin")
    bad_name = invoke("token", "create", "--name", "Not Valid", "--role", "admin")
    bad_role = invoke("token", "create", "--name", "x", "--role", "root")
    revoked = invoke("token", "revoke", "ci")
    again = invoke("token", "revoke", "ci")
    missing = invoke("token", "show", "nobody")

    assert duplicate.exit_code == 1 and "already exists" in plain(duplicate)
    assert bad_name.exit_code == 1 and bad_role.exit_code == 2
    assert revoked.exit_code == 0 and again.exit_code == 1
    assert missing.exit_code == 1
    assert "revoked" in plain(invoke("token", "show", "ci"))
    [record], audits = stored()
    assert record.expires_at is not None and record.revoked_at is not None
    assert [a.action for a in audits] == ["admin.token.create", "admin.token.revoke"]
