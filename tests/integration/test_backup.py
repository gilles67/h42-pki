"""Backups of the database (ADR-0023): consistent copy while writing, CLI backup / list / verify."""

import asyncio
import json
import sqlite3
import stat
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import Result
from tortoise import Tortoise
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.core.backups import BackupKind, backup_name
from h42pki.db import config_for_url
from h42pki.models import AuditLog
from h42pki.server.lock import ServerLock, lock_path
from h42pki.services.backup import create_backup, integrity, periodic_backup
from h42pki.services.restore import _replace
from h42pki.services.schema import apply_migrations, code_migrations
from h42pki.services.settings import SettingsService
from tests.cli_helpers import plain
from tests.conftest import TEST_PASSPHRASE

runner = CliRunner()
LATEST = code_migrations()[-1]


async def test_backup_while_writing_is_consistent(tmp_path: Path) -> None:
    database = tmp_path / "h42pki.sqlite3"
    await Tortoise.init(config=config_for_url(f"sqlite://{database.as_posix()}"))
    await apply_migrations()
    stop = asyncio.Event()

    async def write() -> int:
        count = 0
        while not stop.is_set():
            await AuditLog.record(actor="t", action="write", object_type="t", object_id=count)
            count += 1
            await asyncio.sleep(0)
        return count

    writer = asyncio.create_task(write())
    try:
        await asyncio.sleep(0.05)
        backups = [
            await create_backup(database, BackupKind.AUTO, version="0001_initial", actor=None)
            for _ in range(3)
        ]
    finally:
        stop.set()
        written = await writer
        await Tortoise.close_connections()

    folder = tmp_path / "backups"
    assert written > 0
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    for backup in backups:
        assert integrity(backup.path) == "ok"
        assert stat.S_IMODE(backup.path.stat().st_mode) == 0o600
        with sqlite3.connect(backup.path) as copy:  # self-contained: rollback journal, not WAL
            assert copy.execute("PRAGMA journal_mode").fetchone() == ("delete",)
            assert copy.execute("SELECT count(*) FROM audit_log").fetchone()[0] <= written
    assert sorted(entry.name for entry in folder.iterdir()) == sorted(b.path.name for b in backups)


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{path.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", TEST_PASSPHRASE)
    get_settings.cache_clear()
    return path


def invoke(*args: str) -> Result:
    result = runner.invoke(app, list(args))
    assert "Traceback" not in plain(result)
    return result


@pytest.fixture
def with_ca(database: Path) -> Path:
    init = invoke("authority", "init", "--name", "home42-root", "--common-name", "Root CA")
    assert init.exit_code == 0, plain(init)
    return database


def _only_backup(database: Path) -> Path:
    (path,) = (database.parent / "backups").iterdir()
    return path


def test_backup_list_and_verify(with_ca: Path) -> None:
    made = invoke("backup")
    path = _only_backup(with_ca)
    listing = invoke("backup", "list")
    verified = invoke("backup", "verify", str(path))

    assert made.exit_code == 0 and f"backup: {path}" in plain(made)
    assert f"schema {LATEST}, integrity ok" in plain(made)
    assert "the passphrase is NOT in the backup" in plain(made)
    assert path.name.startswith("h42pki-") and path.name.endswith(f"-{LATEST}.sqlite3")
    assert path.name in plain(listing) and "h42pki" in plain(listing)
    assert verified.exit_code == 0, plain(verified)
    assert "CA keys opened with the current passphrase: 1/1" in plain(verified)
    assert f"schema: {LATEST} (current)" in plain(verified)
    with sqlite3.connect(with_ca) as live:
        (details,) = live.execute(
            "SELECT details FROM audit_log WHERE action = 'db.backup'"
        ).fetchone()
    assert TEST_PASSPHRASE not in details and path.name in plain(made)
    assert TEST_PASSPHRASE.encode() not in path.read_bytes()


def test_backup_to_another_folder(with_ca: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    made = invoke("backup", "--output", str(elsewhere))

    (path,) = elsewhere.iterdir()
    assert made.exit_code == 0 and path.name.startswith("h42pki-")
    assert integrity(path) == "ok"


def test_verify_refuses_another_passphrase(with_ca: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    invoke("backup")
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", "another passphrase entirely")
    get_settings.cache_clear()

    verified = invoke("backup", "verify", str(_only_backup(with_ca)))

    assert verified.exit_code == 1
    assert "opens 0 of the 1 CA keys" in plain(verified)


def test_verify_refuses_a_newer_or_damaged_backup(with_ca: Path, tmp_path: Path) -> None:
    invoke("backup")
    path = _only_backup(with_ca)
    with sqlite3.connect(path) as copy:
        copy.execute(
            "INSERT INTO tortoise_migrations (app, name, applied_at) "
            "VALUES ('models', '0999_future', '2030-01-01T00:00:00+00:00')"
        )
    damaged = tmp_path / "damaged.sqlite3"
    damaged.write_bytes(b"not a database at all" * 100)

    newer = invoke("backup", "verify", str(path))
    broken = invoke("backup", "verify", str(damaged))

    assert newer.exit_code == 1 and "newer than this version" in plain(newer)
    assert broken.exit_code == 1 and "integrity check failed" in plain(broken)


def test_backup_without_database(database: Path) -> None:
    result = invoke("backup")

    assert result.exit_code == 1 and "no database" in plain(result)
    assert not database.exists()


# --- automatic backups and rotation -------------------------------------------------------------


@pytest.fixture
async def live(tmp_path: Path) -> AsyncIterator[Path]:
    database = tmp_path / "h42pki.sqlite3"
    await Tortoise.init(config=config_for_url(f"sqlite://{database.as_posix()}"))
    await apply_migrations()
    yield database
    await Tortoise.close_connections()


def _url(database: Path) -> str:
    return f"sqlite://{database.as_posix()}"


def _names(database: Path) -> list[str]:
    return sorted(entry.name for entry in (database.parent / "backups").iterdir())


async def test_automatic_backup_only_when_due(live: Path) -> None:
    now = datetime.now(UTC)

    first = await periodic_backup(_url(live), now=now)
    again = await periodic_backup(_url(live), now=now + timedelta(hours=23))
    due = await periodic_backup(_url(live), now=now + timedelta(hours=24, seconds=1))

    assert first is not None and first.kind is BackupKind.AUTO and again is None
    assert due is not None and len(_names(live)) == 2
    assert first.path.name.startswith("auto-") and first.version == LATEST
    assert await AuditLog.filter(action="db.backup", actor="system").count() == 2


async def test_rotation_spares_manual_and_pre_migration_backups(live: Path) -> None:
    folder = live.parent / "backups"
    folder.mkdir()
    old = datetime.now(UTC) - timedelta(days=30)
    autos = [
        backup_name(BackupKind.AUTO, old + timedelta(days=d), "0001_initial") for d in range(3)
    ]
    kept = [
        backup_name(BackupKind.MANUAL, old, "0001_initial"),
        backup_name(BackupKind.PRE_RESTORE, old, "0001_initial"),
        backup_name(BackupKind.PRE_PASSPHRASE, old, "0001_initial"),
        *[backup_name(BackupKind.PRE_MIGRATION, old + timedelta(days=d), "x") for d in range(3)],
    ]
    for name in [*autos, *kept]:
        (folder / name).write_bytes(b"")
    await SettingsService().set("backup.keep", 2, actor="test")
    await SettingsService().set("backup.pre_migration_keep", 3, actor="test")

    made = await periodic_backup(_url(live))  # the newest auto is 28 days old: due

    assert made is not None
    assert _names(live) == sorted([made.path.name, autos[2], *kept])
    entry = await AuditLog.get(action="db.backup.delete")
    assert sorted(entry.details["deleted"]) == sorted(autos[:2])


async def test_disabled_automatic_backups(live: Path) -> None:
    await SettingsService().set("backup.enabled", False, actor="test")

    assert await periodic_backup(_url(live)) is None
    assert not (live.parent / "backups").exists()


# --- restore -------------------------------------------------------------------------------------


def _token_names(database: Path) -> list[str]:
    with sqlite3.connect(database) as db:
        return [row[0] for row in db.execute("SELECT name FROM admin_token ORDER BY name")]


def test_restore_puts_the_backup_back(with_ca: Path) -> None:
    invoke("token", "create", "--name", "before", "--role", "read")
    invoke("backup")
    backup = _only_backup(with_ca)
    invoke("token", "create", "--name", "after", "--role", "read")

    restored = invoke("restore", str(backup))

    assert restored.exit_code == 0, plain(restored)
    assert _token_names(with_ca) == ["before"]
    previous = [p for p in (with_ca.parent / "backups").iterdir() if p.name.startswith("pre-")]
    assert len(previous) == 1 and previous[0].name.startswith("pre-restore-")
    assert _token_names(previous[0]) == ["after", "before"]  # the replaced database, kept
    assert f"the replaced database is kept in {previous[0]}" in plain(restored)
    assert "certificates issued after the backup are unknown" in plain(restored)
    with sqlite3.connect(with_ca) as db:
        (actor, details) = db.execute(
            "SELECT actor, details FROM audit_log WHERE action = 'db.restore'"
        ).fetchone()
    assert actor == "cli" and json.loads(details)["file"] == backup.name
    assert invoke("db", "status").exit_code == 0


def test_restore_refused_while_the_server_runs(with_ca: Path) -> None:
    invoke("backup")
    lock = ServerLock(lock_path(with_ca))
    assert lock.acquire()
    try:
        refused = invoke("restore", str(_only_backup(with_ca)))
    finally:
        lock.release()

    assert refused.exit_code == 1 and "the server is running" in plain(refused)
    assert not any(p.name.startswith("pre-restore") for p in (with_ca.parent / "backups").iterdir())


def test_restore_refused_with_another_passphrase_or_a_newer_schema(
    with_ca: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    invoke("backup")
    backup = _only_backup(with_ca)
    newer = backup.with_name("newer.sqlite3")
    newer.write_bytes(backup.read_bytes())
    with sqlite3.connect(newer) as copy:
        copy.execute(
            "INSERT INTO tortoise_migrations (app, name, applied_at) "
            "VALUES ('models', '0999_future', '2030-01-01T00:00:00+00:00')"
        )
    before = with_ca.read_bytes()

    future = invoke("restore", str(newer))
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", "another passphrase entirely")
    get_settings.cache_clear()
    wrong = invoke("restore", str(backup))

    assert future.exit_code == 1 and "newer than this version" in plain(future)
    assert wrong.exit_code == 1 and "not the passphrase of this backup" in plain(wrong)
    assert with_ca.read_bytes() == before
    assert sorted(p.name for p in backup.parent.iterdir()) == sorted([backup.name, newer.name])


def test_restore_over_a_damaged_database(with_ca: Path) -> None:
    invoke("backup")
    backup = _only_backup(with_ca)
    with_ca.write_bytes(b"\x00" * 4096)  # the reason to restore

    restored = invoke("restore", str(backup))

    assert restored.exit_code == 0, plain(restored)
    assert "damaged: copied as is" in plain(restored)
    assert integrity(with_ca) == "ok" and invoke("db", "status").exit_code == 0


def test_replacement_drops_the_side_files_of_the_old_database(tmp_path: Path) -> None:
    """A -wal left beside the restored file would be replayed into it."""
    database, backup = tmp_path / "h42pki.sqlite3", tmp_path / "backup.sqlite3"
    database.write_bytes(b"old")
    backup.write_bytes(b"new")
    for suffix in ("-wal", "-shm"):
        (tmp_path / f"h42pki.sqlite3{suffix}").write_bytes(b"stale")

    _replace(database, backup)

    assert database.read_bytes() == b"new"
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    assert sorted(p.name for p in tmp_path.iterdir()) == ["backup.sqlite3", "h42pki.sqlite3"]


async def test_regression_B69_long_backup_names_are_audited(live: Path) -> None:
    """The file name goes to the details: it is longer than an audit object id (64)."""
    version = "0002_a_rather_long_migration_name_for_a_test"

    made = await create_backup(live, BackupKind.PRE_PASSPHRASE, version=version, actor="cli")

    entry = await AuditLog.get(action="db.backup")
    assert len(made.path.name) > 64 and entry.details["file"] == made.path.name
    assert entry.object_id == "pre-passphrase"
