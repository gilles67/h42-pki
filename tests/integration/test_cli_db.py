"""`h42pki db status|upgrade` (ADR-0023)."""

from pathlib import Path

import pytest
from click.testing import Result
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.services.schema import code_migrations
from tests.cli_helpers import plain

LATEST = code_migrations()[-1]

runner = CliRunner()


@pytest.fixture(autouse=True)
def database(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{path.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()
    return path


def invoke(*args: str) -> Result:
    result = runner.invoke(app, list(args))
    assert "Traceback" not in plain(result)
    return result


def test_status_of_a_new_database_changes_nothing(database: Path) -> None:
    first = invoke("db", "status")
    second = invoke("db", "status")

    assert first.exit_code == 1 and "status: empty" in plain(first)
    assert f"schema version: - (code: {LATEST})" in plain(first)
    assert second.exit_code == 1  # status never migrates


def test_upgrade_then_status(database: Path) -> None:
    upgrade = invoke("db", "upgrade")
    status = invoke("db", "status")
    again = invoke("db", "upgrade")

    assert upgrade.exit_code == 0 and f"applied: {', '.join(code_migrations())}" in plain(upgrade)
    assert "backup" not in plain(upgrade)  # nothing to save in an empty database
    assert status.exit_code == 0 and "status: up to date" in plain(status)
    assert f"schema version: {LATEST} (code: {LATEST})" in plain(status)
    assert again.exit_code == 0 and "nothing to apply" in plain(again)
    assert not (database.parent / "backups").exists()


def test_first_command_migrates_an_empty_database(database: Path) -> None:
    listing = invoke("profile", "list")
    status = invoke("db", "status")

    assert listing.exit_code == 0
    assert status.exit_code == 0 and "up to date" in plain(status)
