"""SCEP: PKIOperation limited per address before any decryption, challenge ID lockout (B58,
ADR-0021)."""

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import time_machine
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from httpx import AsyncClient
from tortoise import Tortoise
from typer.testing import CliRunner

from h42pki.cli import app as cli_app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.core.cms import FailInfo, MessageType, PkiStatus
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.keystore.software import SoftwareKeyStore
from h42pki.models import AuditLog, EnrollmentCredential
from h42pki.services.credentials import LockoutPolicy
from h42pki.services.rate_limit import Category
from h42pki.services.scep_challenges import ScepChallengeService
from h42pki.services.schema import apply_migrations
from h42pki.services.settings import SettingsService
from tests.cli_helpers import plain
from tests.integration import test_scep_pki
from tests.integration.test_scep_pki import PKI_MESSAGE, Send, challenge, enrolment, new_client

# Fixtures of the SCEP tests, shared by this module.
device_key = test_scep_pki.device_key
ra = test_scep_pki.ra
send = test_scep_pki.send

WRONG_SECRET = "A" * 32


def _wrong(text: str) -> str:
    return f"{text.split('-')[0]}-{WRONG_SECRET}"


async def _attempt(
    send: Send, key: rsa.RSAPrivateKey, ra: x509.Certificate, secret: str
) -> tuple[PkiStatus, FailInfo | None]:
    reply = await send(new_client(key, ra), MessageType.PKCS_REQ, enrolment(key, secret))
    return reply.status, reply.fail_info


async def test_challenge_id_locked_like_a_wrong_challenge(
    send: Send, ra: x509.Certificate, device_key: rsa.RSAPrivateKey
) -> None:
    text = await challenge(max_uses=None)
    wrong = (PkiStatus.FAILURE, FailInfo.BAD_REQUEST)

    for _ in range(5):
        assert await _attempt(send, device_key, ra, _wrong(text)) == wrong
    # The right challenge is now refused with the very same answer.
    assert await _attempt(send, device_key, ra, text) == wrong

    identifier = text.split("-")[0]
    credential = await EnrollmentCredential.get(identifier=identifier)
    assert credential.failed_attempts == 5 and credential.locked_until is not None
    assert credential.use_count == 0
    [audit] = await AuditLog.filter(action="scep.challenge.locked")
    assert audit.actor == "system" and audit.details["identifier"] == identifier
    assert text not in str(audit.details) and WRONG_SECRET not in str(audit.details)

    with time_machine.travel(datetime.now(UTC) + timedelta(minutes=16)):
        status, _ = await _attempt(send, device_key, ra, text)
    assert status is PkiStatus.SUCCESS


async def test_unlock_by_the_api(
    client: AsyncClient, send: Send, ra: x509.Certificate, device_key: rsa.RSAPrivateKey
) -> None:
    await SettingsService().set("scep.challenge_lockout_threshold", 2, actor="cli")
    text = await challenge()
    identifier = text.split("-")[0]
    for _ in range(2):
        await _attempt(send, device_key, ra, _wrong(text))
    shown = (await client.get(f"/api/v1/scep/challenges/{identifier}")).json()
    assert shown["locked_until"] is not None and shown["usable"] is False

    unlocked = await client.post(f"/api/v1/scep/challenges/{identifier}/unlock")

    assert unlocked.status_code == 200 and unlocked.json()["locked_until"] is None
    status, _ = await _attempt(send, device_key, ra, text)
    assert status is PkiStatus.SUCCESS
    assert await AuditLog.filter(action="scep.challenge.unlock").count() == 1


async def test_unknown_challenge_id_is_locked_in_memory(
    app: FastAPI, send: Send, ra: x509.Certificate, device_key: rsa.RSAPrivateKey
) -> None:
    ghost = f"ZZZZZZZZ-{WRONG_SECRET}"
    for _ in range(5):
        status, _ = await _attempt(send, device_key, ra, ghost)
        assert status is PkiStatus.FAILURE

    limiter = app.state.rate_limiter
    assert limiter.lockout(Category.SCEP_LOCKOUT, "ZZZZZZZZ").is_locked(datetime.now(UTC))


async def test_operations_limited_per_address_before_decryption(
    client: AsyncClient,
    ra: x509.Certificate,
    device_key: rsa.RSAPrivateKey,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await SettingsService().set("scep.pki_operations_per_minute", 2, actor="cli")
    decryptions: list[bytes] = []
    real = SoftwareKeyStore.decrypt

    async def counting(self: SoftwareKeyStore, stored: bytes, ciphertext: bytes) -> bytes:
        decryptions.append(ciphertext)
        return await real(self, stored, ciphertext)

    monkeypatch.setattr(SoftwareKeyStore, "decrypt", counting)
    text = await challenge(max_uses=None)

    statuses = []
    for _ in range(3):
        scep = new_client(device_key, ra)
        response = await client.post(
            "/scep/tls_client",
            params={"operation": "PKIOperation"},
            content=scep.message(MessageType.PKCS_REQ, enrolment(device_key, text)),
            headers={"Content-Type": PKI_MESSAGE},
        )
        statuses.append(response.status_code)

    assert statuses == [200, 200, 429]
    assert len(decryptions) == 2
    assert response.headers["content-type"].startswith("text/plain")
    assert int(response.headers["retry-after"]) >= 1
    # GetCACaps and GetCACert are not counted.
    caps = await client.get("/scep/tls_client", params={"operation": "GetCACaps"})
    assert caps.status_code == 200


def test_cli_unlock(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    database = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{database.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()

    async def lock() -> str:
        settings = get_settings()
        ensure_sqlite_directory(settings.database_url)
        await Tortoise.init(config=tortoise_config(settings))
        await apply_migrations()  # a CLI database: migrated, as the CLI expects
        text = await challenge()
        policy = LockoutPolicy.minutes(1, 15)
        await ScepChallengeService().check(_wrong(text), lockout=policy)
        await Tortoise.close_connections()
        return text.split("-")[0]

    identifier = asyncio.run(lock())
    runner = CliRunner()

    listed = runner.invoke(cli_app, ["scep", "challenge", "list"])
    unlocked = runner.invoke(cli_app, ["scep", "challenge", "unlock", identifier])
    shown = runner.invoke(cli_app, ["scep", "challenge", "show", identifier])

    assert "locked" in plain(listed)
    assert unlocked.exit_code == 0 and "unlocked" in plain(unlocked)
    assert "usable" in plain(shown) and "Locked until  -" in plain(shown)
