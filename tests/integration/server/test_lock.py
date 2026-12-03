"""Exclusive lock of `h42pki serve` (ADR-0023): one server per database, and the commands that
need it stopped are refused while it runs."""

import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from h42pki.config import ENV_PREFIX
from h42pki.errors import ServerRunning
from h42pki.server.lock import ServerLock, lock_path, server_stopped
from tests.integration.server.instance import CLI, Instance, listening


def test_lock_is_exclusive_and_released(tmp_path: Path) -> None:
    path = lock_path(tmp_path / "h42pki.sqlite3")
    first, second = ServerLock(path), ServerLock(path)

    assert path.name == "h42pki.lock"
    assert first.acquire() and first.acquire()  # held: idempotent
    assert not second.acquire()
    assert path.read_text().strip().isdigit()  # PID of the holder, for information
    first.release()
    assert second.acquire()
    second.release()


def test_server_stopped_refuses_while_held(tmp_path: Path) -> None:
    url = f"sqlite://{(tmp_path / 'h42pki.sqlite3').as_posix()}"
    held = ServerLock(lock_path(tmp_path / "h42pki.sqlite3"))
    assert held.acquire()

    with pytest.raises(ServerRunning, match="podman run --rm") as refused:
        with server_stopped(url, "restore FILE"):
            pass
    held.release()
    with server_stopped(url, "restore FILE"):
        pass  # free now

    assert "h42pki restore FILE" in refused.value.detail
    with server_stopped("sqlite://:memory:", "restore FILE"):
        pass  # no file, no lock


@pytest.fixture
def server(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Instance]:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    instance = Instance(tmp_path)
    instance.serve()
    instance.wait(lambda: listening(instance.http_port), "HTTP")
    yield instance
    instance.kill()


def test_running_server_holds_the_lock(server: Instance) -> None:
    upgrade = server.cli("db", "upgrade")
    status = server.cli("db", "status")  # read-only commands are not concerned
    second = subprocess.run(  # noqa: S603 - our own CLI
        [*CLI, "serve"], env=server.env, capture_output=True, text=True, timeout=60, check=False
    )

    assert upgrade.returncode == 1 and "the server is running" in upgrade.stderr
    assert "podman run --rm" in upgrade.stderr
    assert status.returncode == 0, status.stderr
    assert second.returncode == 2 and "another `h42pki serve` uses this database" in second.stderr
    code, _ = server.stop()
    assert code == 0
    after = server.cli("db", "upgrade")
    assert after.returncode == 0, after.stderr  # released when the server stops


def test_wrong_passphrase_stops_the_server_early(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B66: exit 2 with a clear message, before any heartbeat (no half "healthy" server)."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))  # heartbeat path of the instance
    server = Instance(tmp_path)
    init = server.cli("authority", "init", "--name", "home42-root", "--common-name", "Root CA")
    assert init.returncode == 0, init.stderr
    server.env[f"{ENV_PREFIX}CA_PASSPHRASE"] = "not the passphrase of this CA"

    result = subprocess.run(  # noqa: S603 - our own CLI
        [*CLI, "serve"], env=server.env, capture_output=True, text=True, timeout=60, check=False
    )

    assert result.returncode == 2
    assert "the passphrase does not open the CA key of this database" in result.stderr
    assert "not the passphrase of this CA" not in result.stderr
    assert not server.heartbeat.exists()
    assert "Traceback" not in result.stderr
