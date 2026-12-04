"""Warning before the end of the CA certificate, then degraded once it has ended (lot 7c)."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
import time_machine
from httpx import AsyncClient
from typer.testing import CliRunner

from h42pki.cli import app as cli
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.models import Certificate
from h42pki.services.settings import SettingsService
from h42pki.tasks.maintenance import log_ca_expiry
from tests.cli_helpers import plain
from tests.conftest import TEST_PASSPHRASE, RootFactory
from tests.x509_helpers import csr_pem, make_csr, name


async def test_far_from_the_end(client: AsyncClient, make_root: RootFactory) -> None:
    await make_root()  # ten years

    body = (await client.get("/health")).json()

    assert body["status"] == "ok" and body["warnings"] == []
    assert body["authority_expiry"]["state"] == "ok"
    assert body["authority_expiry"]["days_left"] >= 3649


async def test_warning_keeps_the_status_ok(
    client: AsyncClient, make_root: RootFactory, caplog: pytest.LogCaptureFixture
) -> None:
    await make_root(validity_days=100)  # below the 180 days of the default threshold

    body = (await client.get("/health")).json()
    await log_ca_expiry()

    assert body["status"] == "ok"
    assert body["authority_expiry"]["state"] == "expiring"
    assert body["authority_expiry"]["days_left"] in (99, 100)
    [warning] = body["warnings"]
    assert warning.startswith("the CA certificate expires in ") and "section 12" in warning
    assert "the CA certificate expires in" in caplog.text


async def test_threshold_is_a_hot_setting(client: AsyncClient, make_root: RootFactory) -> None:
    await make_root(validity_days=100)
    await SettingsService().set("authority.expiry_warning_days", 30, actor="cli")

    body = (await client.get("/health")).json()

    assert body["authority_expiry"]["state"] == "ok" and body["warnings"] == []


async def test_expired_ca_is_degraded_and_issues_nothing(
    client: AsyncClient, make_root: RootFactory, key_for: Any, caplog: pytest.LogCaptureFixture
) -> None:
    root = await make_root(validity_days=2)
    end = (await Certificate.get(authority_id=root.id)).not_after
    csr = csr_pem(make_csr(key_for_ec(key_for), name(CN="a.test"), sans=["dns:a.test"]))

    with time_machine.travel(end + timedelta(hours=1)):
        body = (await client.get("/health")).json()
        refused = await client.post(
            "/api/v1/requests", json={"csr_pem": csr, "profile": "tls_server"}
        )
        await log_ca_expiry()

    assert body["status"] == "degraded" and body["authority_expiry"]["state"] == "expired"
    assert any("has expired" in warning for warning in body["warnings"])
    assert refused.status_code == 503
    assert "expired" in refused.json()["detail"]
    assert "ERROR" in caplog.text and "has expired" in caplog.text


def key_for_ec(key_for: Any) -> Any:
    from h42pki.core.keys import KeyAlgorithm

    return key_for(KeyAlgorithm.EC_P256)


def test_authority_status_shows_the_expiry(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(
        f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{(tmp_path / 'h.sqlite3').as_posix()}"
    )
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", TEST_PASSPHRASE)
    get_settings.cache_clear()
    runner = CliRunner()
    init = runner.invoke(
        cli,
        ["authority", "init", "--name", "short", "--common-name", "Short", "--validity-days", "50"],
    )
    assert init.exit_code == 0, plain(init)

    status = runner.invoke(cli, ["authority", "status"])

    assert status.exit_code == 0, plain(status)
    assert "Expires" in plain(status) and "in 49 days" in plain(status)
    assert "warning: the CA certificate expires in 49 days" in plain(status)


def test_healthcheck_shows_the_warning_and_stays_healthy(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import tempfile

    from h42pki.cli.health import check
    from h42pki.heartbeat import heartbeat_path, write_heartbeat

    test_authority_status_shows_the_expiry(monkeypatch, tmp_path)  # a CA of 50 days
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    settings = get_settings()
    write_heartbeat(heartbeat_path(settings.database_url))

    healthy, message = check(settings)

    assert healthy
    first, second = message.splitlines()
    assert first.startswith("healthy: database answers")
    assert second.startswith("warning: the CA certificate expires in 49 days")
