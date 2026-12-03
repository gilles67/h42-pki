"""EST: per-address limit of Basic attempts and account lockout (B56, ADR-0021)."""

import asyncio
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import time_machine
from httpx import AsyncClient
from tortoise import Tortoise
from typer.testing import CliRunner

from h42pki.cli import app as cli_app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.core.keys import KeyAlgorithm
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.models import AuditLog, EnrollmentCredential
from h42pki.services import est_accounts
from h42pki.services.credentials import LockoutPolicy
from h42pki.services.est_accounts import EstAccountService
from h42pki.services.schema import apply_migrations
from h42pki.services.settings import SettingsService
from tests.cli_helpers import plain
from tests.integration import test_est
from tests.integration.test_est import PASSWORD, basic, csr_body, enroll

est = test_est.est  # fixture shared with the EST tests

KeyFor = Callable[[KeyAlgorithm], Any]
WRONG = "not the password"


@pytest.fixture
def scrypt_calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Each scrypt verification made by EST authentication."""
    calls: list[str] = []
    real = est_accounts.verify_password

    def counting(password: str, stored: str | None) -> bool:
        calls.append(password)
        return real(password, stored)

    monkeypatch.setattr(est_accounts, "verify_password", counting)
    return calls


async def _fail(client: AsyncClient, body: bytes, times: int, user: str = "alice") -> list[int]:
    return [(await enroll(client, body, **basic(user, WRONG))).status_code for _ in range(times)]


@pytest.mark.usefixtures("est")
async def test_locked_after_the_threshold_without_scrypt(
    client: AsyncClient, key_for: KeyFor, scrypt_calls: list[str]
) -> None:
    body = csr_body(key_for)

    assert await _fail(client, body, 5) == [401] * 5
    assert len(scrypt_calls) == 5
    locked = await enroll(client, body, **basic())

    # The right password is refused like a wrong one, and costs no scrypt.
    assert locked.status_code == 401
    assert locked.text == "authentication required\n"
    assert locked.headers["www-authenticate"] == 'Basic realm="h42pki-est"'
    assert len(scrypt_calls) == 5
    account = await EnrollmentCredential.get(identifier="alice")
    assert account.failed_attempts == 5 and account.locked_until is not None
    [audit] = await AuditLog.filter(action="est.account.locked")
    assert audit.actor == "system" and audit.details["username"] == "alice"
    assert PASSWORD not in str(audit.details) and WRONG not in str(audit.details)


@pytest.mark.usefixtures("est")
async def test_released_on_its_own(client: AsyncClient, key_for: KeyFor) -> None:
    body = csr_body(key_for)
    await _fail(client, body, 5)

    with time_machine.travel(datetime.now(UTC) + timedelta(minutes=16)):
        response = await enroll(client, body, **basic())

    assert response.status_code == 200
    account = await EnrollmentCredential.get(identifier="alice")
    assert account.failed_attempts == 0 and account.locked_until is None


@pytest.mark.usefixtures("est")
async def test_a_success_resets_the_counter(client: AsyncClient, key_for: KeyFor) -> None:
    body = csr_body(key_for)
    await _fail(client, body, 4)
    assert (await enroll(client, body, **basic())).status_code == 200

    assert await _fail(client, body, 4) == [401] * 4
    assert (await enroll(client, body, **basic())).status_code == 200


@pytest.mark.usefixtures("est")
async def test_unlock_by_the_api(client: AsyncClient, key_for: KeyFor) -> None:
    body = csr_body(key_for)
    await _fail(client, body, 5)
    shown = (await client.get("/api/v1/est/accounts/alice")).json()
    assert shown["locked_until"] is not None

    unlocked = await client.post("/api/v1/est/accounts/alice/unlock")

    assert unlocked.status_code == 200 and unlocked.json()["locked_until"] is None
    assert (await enroll(client, body, **basic())).status_code == 200
    [audit] = await AuditLog.filter(action="est.account.unlock")
    assert audit.details["was_locked"] is True


@pytest.mark.usefixtures("est")
async def test_threshold_and_duration_are_hot(client: AsyncClient, key_for: KeyFor) -> None:
    await SettingsService().set("est.lockout_threshold", 2, actor="cli")
    await SettingsService().set("est.lockout_minutes", 1, actor="cli")
    body = csr_body(key_for)
    await _fail(client, body, 2)

    assert (await enroll(client, body, **basic())).status_code == 401
    with time_machine.travel(datetime.now(UTC) + timedelta(seconds=61)):
        assert (await enroll(client, body, **basic())).status_code == 200


@pytest.mark.usefixtures("est")
async def test_unknown_user_name_is_locked_too(
    client: AsyncClient, key_for: KeyFor, scrypt_calls: list[str]
) -> None:
    body = csr_body(key_for)

    assert await _fail(client, body, 6, user="ghost") == [401] * 6
    # Same behaviour as a real account: no scrypt once locked.
    assert len(scrypt_calls) == 5


@pytest.mark.usefixtures("est")
async def test_attempts_limited_per_address(client: AsyncClient, key_for: KeyFor) -> None:
    await SettingsService().set("est.auth_attempts_per_minute", 3, actor="cli")
    await SettingsService().set("est.lockout_threshold", 100, actor="cli")
    body = csr_body(key_for)

    statuses = await _fail(client, body, 4)

    assert statuses == [401, 401, 401, 429]
    refused = await enroll(client, body, **basic())
    assert refused.status_code == 429
    assert refused.headers["content-type"].startswith("text/plain")
    assert int(refused.headers["retry-after"]) >= 1
    # Without Basic (client certificate or nothing), nothing is counted.
    assert (await enroll(client, body)).status_code == 401
    assert await AuditLog.filter(action="ratelimit.exceeded").count() == 1


async def test_lockout_policy_without_settings_is_off(client: AsyncClient) -> None:
    await EstAccountService().create("bob", password=PASSWORD, actor="cli")
    for _ in range(10):
        assert await EstAccountService().authenticate("bob", WRONG) is None
    assert await EstAccountService().authenticate("bob", PASSWORD) is not None

    policy = LockoutPolicy.minutes(2, 15)
    for _ in range(2):
        await EstAccountService().authenticate("bob", WRONG, lockout=policy)
    assert await EstAccountService().authenticate("bob", PASSWORD, lockout=policy) is None


def test_cli_unlock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    database = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{database.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()

    async def lock() -> None:
        settings = get_settings()
        ensure_sqlite_directory(settings.database_url)
        await Tortoise.init(config=tortoise_config(settings))
        await apply_migrations()  # a CLI database: migrated, as the CLI expects
        await EstAccountService().create("carol", password=PASSWORD, actor="cli")
        policy = LockoutPolicy.minutes(1, 15)
        await EstAccountService().authenticate("carol", WRONG, lockout=policy)
        await Tortoise.close_connections()

    asyncio.run(lock())
    runner = CliRunner()

    shown = runner.invoke(cli_app, ["est", "account", "show", "carol"])
    unlocked = runner.invoke(cli_app, ["est", "account", "unlock", "carol"])
    again = runner.invoke(cli_app, ["est", "account", "show", "carol"])

    assert "Locked until" in plain(shown) and str(datetime.now(UTC).year) in plain(shown)
    assert unlocked.exit_code == 0 and "unlocked" in plain(unlocked)
    assert "Locked until  -" in plain(again)
