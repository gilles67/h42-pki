"""Schema migrations (ADR-0023): models without migration, migrated schema, status, rollback."""

import asyncio
import sqlite3
import stat
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError
from tortoise import Tortoise, connections
from tortoise.exceptions import IntegrityError
from tortoise.migrations.autodetector import MigrationAutodetector
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, Settings, get_settings
from h42pki.db import config_for_url
from h42pki.errors import MigrationFailed, SchemaMismatch
from h42pki.models import AuditLog
from h42pki.services.database import Purpose, prepare_schema
from h42pki.services.schema import (
    MIGRATION_TABLE,
    apply_migrations,
    apps_config,
    code_migrations,
    schema_status,
)
from tests.cli_helpers import plain

FAKE_MIGRATIONS = "h42pki_test_migrations"
INITIAL = Path(__file__).parents[2] / "src" / "h42pki" / "migrations" / "0001_initial.py"
CODE = tuple(code_migrations())  # the real migrations, in order
LATEST = CODE[-1]


async def _open(path: Path) -> None:
    await Tortoise.init(config=config_for_url(f"sqlite://{path.as_posix()}"))


@pytest.fixture
async def database(tmp_path: Path) -> AsyncIterator[Path]:
    path = tmp_path / "h42pki.sqlite3"
    await _open(path)
    yield path
    await Tortoise.close_connections()


def _schema(path: Path) -> dict[str, object]:
    """Tables, columns (by name), foreign keys and indexes (by columns), as SQLite reports them.

    Column order and the text of CREATE TABLE are not compared: a migration that adds a column
    puts it last, and a unique constraint added later is an index rather than an inline UNIQUE.
    """
    with sqlite3.connect(path) as db:
        result: dict[str, object] = {}
        tables = db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' AND name != ?",
            (MIGRATION_TABLE,),
        ).fetchall()
        for (name,) in tables:
            indexes = []
            for row in db.execute(f"PRAGMA index_list('{name}')"):
                columns = [c[2] for c in db.execute(f"PRAGMA index_info('{row[1]}')")]
                indexes.append((row[2], tuple(columns)))  # (unique, columns)
            columns = sorted(
                (row[1], row[2], row[3], row[4], row[5])  # name, type, not null, default, pk
                for row in db.execute(f"PRAGMA table_info('{name}')")
            )
            foreign_keys = sorted(
                row[2:]  # table, from, to, on update, on delete, match
                for row in db.execute(f"PRAGMA foreign_key_list('{name}')")
            )
            result[name] = (columns, foreign_keys, sorted(indexes))
        return result


async def test_models_have_no_change_without_migration(database: Path) -> None:
    """`makemigrations` would write nothing: every model change has its migration."""
    writers = await MigrationAutodetector(Tortoise.apps, apps_config()).changes()

    assert writers == [], "models changed without migration: run makemigrations (ADR-0023)"


async def test_migrated_schema_is_the_schema_of_the_models(tmp_path: Path) -> None:
    migrated, generated = tmp_path / "migrated.sqlite3", tmp_path / "generated.sqlite3"
    await _open(migrated)
    await apply_migrations()
    await Tortoise.close_connections()
    await _open(generated)
    await Tortoise.generate_schemas()
    await Tortoise.close_connections()

    expected = _schema(generated)
    assert len(expected) >= 19
    assert _schema(migrated) == expected


async def test_status_of_an_empty_then_migrated_database(database: Path) -> None:
    empty = await schema_status()
    applied = await apply_migrations()
    current = await schema_status()
    again = await apply_migrations()

    assert empty.empty and not empty.up_to_date and empty.version is None
    assert empty.pending == CODE and empty.latest == LATEST
    assert applied == list(CODE)
    assert current.up_to_date and current.version == LATEST and not current.pending
    assert again == []


async def test_newer_database_is_refused(database: Path) -> None:
    await apply_migrations()
    await connections.get("default").execute_query(
        "INSERT INTO tortoise_migrations (app, name, applied_at) "
        "VALUES ('models', '0999_future', '2030-01-01T00:00:00+00:00')"
    )

    status = await schema_status()
    with pytest.raises(SchemaMismatch, match="newer than this version"):
        await apply_migrations()

    assert status.newer and status.unknown == ("0999_future",) and not status.up_to_date


async def test_database_created_before_migrations_is_refused(database: Path) -> None:
    await Tortoise.generate_schemas()

    status = await schema_status()
    with pytest.raises(SchemaMismatch, match="created before migrations"):
        await apply_migrations()

    assert status.legacy and not status.empty


@pytest.fixture
def fake_migrations(tmp_path: Path) -> Path:
    """A migrations package: the real initial migration, then the test adds its own."""
    package = tmp_path / "modules" / FAKE_MIGRATIONS
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("")
    (package / "0001_initial.py").write_text(INITIAL.read_text(encoding="utf-8"), "utf-8")
    sys.path.insert(0, str(package.parent))
    yield package
    sys.path.remove(str(package.parent))
    for name in [m for m in sys.modules if m.startswith(FAKE_MIGRATIONS)]:
        del sys.modules[name]


def _second_migration(package: Path, operations: str) -> None:
    (package / "0002_second.py").write_text(
        "from tortoise import migrations\n"
        "from tortoise.migrations import operations as ops\n\n"
        "class Migration(migrations.Migration):\n"
        "    dependencies = [('models', '0001_initial')]\n"
        f"    operations = [{operations}]\n",
        "utf-8",
    )


async def test_pending_migration_is_applied(database: Path, fake_migrations: Path) -> None:
    await apply_migrations(FAKE_MIGRATIONS)
    _second_migration(fake_migrations, "ops.RunSQL('CREATE TABLE second_table (id INTEGER)')")

    pending = await schema_status(FAKE_MIGRATIONS)
    applied = await apply_migrations(FAKE_MIGRATIONS)

    assert pending.pending == ("0002_second",) and pending.version == "0001_initial"
    assert applied == ["0002_second"]
    assert (await schema_status(FAKE_MIGRATIONS)).version == "0002_second"


async def test_failed_migration_changes_nothing(database: Path, fake_migrations: Path) -> None:
    """The operations and the record of a migration are one transaction."""
    await apply_migrations(FAKE_MIGRATIONS)
    _second_migration(
        fake_migrations,
        "ops.RunSQL('CREATE TABLE half_done (id INTEGER)'), ops.RunSQL('SELECT * FROM nowhere')",
    )

    with pytest.raises(Exception, match="nowhere"):
        await apply_migrations(FAKE_MIGRATIONS)
    status = await schema_status(FAKE_MIGRATIONS)
    _, rows = await connections.get("default").execute_query(
        "SELECT name FROM sqlite_master WHERE name = 'half_done'"
    )

    assert status.version == "0001_initial" and status.pending == ("0002_second",)
    assert rows == []


async def test_no_foreign_key_cycle_between_models(database: Path) -> None:
    """B27: Tortoise migrations drop one column of a cycle without any error. Self-references
    (Authority.parent) are fine; a cycle across tables is not."""
    graph: dict[str, set[str]] = {}
    for name, model in Tortoise.apps["models"].items():
        meta = model._meta
        targets = graph.setdefault(name, set())
        for field_name in meta.fk_fields | meta.o2o_fields:
            related = meta.fields_map[field_name].related_model  # type: ignore[attr-defined]
            if related is not model:
                targets.add(related.__name__)

    def reaches(start: str, goal: str, seen: set[str]) -> bool:
        for target in graph.get(start, ()):
            if target == goal or (target not in seen and reaches(target, goal, seen | {target})):
                return True
        return False

    cycles = [name for name in graph if reaches(name, name, set())]
    assert cycles == []


# --- opening the database (services/database.py) ----------------------------------------------


def _settings(path: Path) -> Settings:
    return Settings(database_url=f"sqlite://{path.as_posix()}", environment="test")


def _backups(path: Path) -> list[str]:
    folder = path.parent / "backups"
    return sorted(entry.name for entry in folder.iterdir()) if folder.is_dir() else []


async def test_empty_database_is_migrated_without_backup(database: Path) -> None:
    prepared = await prepare_schema(_settings(database), Purpose.COMMAND, actor="cli")

    assert prepared.applied == CODE and prepared.backup is None
    assert _backups(database) == []
    assert not await AuditLog.filter(action="db.migrate").exists()  # nothing to tell


async def test_up_to_date_database_is_left_alone(database: Path) -> None:
    await apply_migrations()

    prepared = await prepare_schema(_settings(database), Purpose.SERVE, actor="system")

    assert prepared.applied == () and prepared.backup is None and _backups(database) == []


async def test_server_migrates_after_a_backup(database: Path, fake_migrations: Path) -> None:
    await apply_migrations(FAKE_MIGRATIONS)
    await AuditLog.record(actor="cli", action="before", object_type="t", object_id="1")
    _second_migration(fake_migrations, "ops.RunSQL('CREATE TABLE second_table (id INTEGER)')")

    prepared = await prepare_schema(
        _settings(database), Purpose.SERVE, actor="system", migrations_module=FAKE_MIGRATIONS
    )
    entry = await AuditLog.get(action="db.migrate")

    assert prepared.applied == ("0002_second",) and prepared.backup is not None
    assert _backups(database) == [prepared.backup.name]
    assert prepared.backup.name.startswith("pre-migration-")
    assert prepared.backup.name.endswith("-0001_initial.sqlite3")
    assert stat.S_IMODE(prepared.backup.stat().st_mode) == 0o600
    with sqlite3.connect(prepared.backup) as copy:  # the database before the migration
        names = {row[0] for row in copy.execute("SELECT name FROM sqlite_master")}
        assert "second_table" not in names
        assert copy.execute("SELECT action FROM audit_log").fetchall() == [("before",)]
    assert entry.actor == "system" and entry.details["applied"] == ["0002_second"]
    assert entry.details["backup"] == prepared.backup.name


async def test_command_refuses_a_database_behind_the_code(
    database: Path, fake_migrations: Path
) -> None:
    await apply_migrations(FAKE_MIGRATIONS)
    _second_migration(fake_migrations, "ops.RunSQL('CREATE TABLE second_table (id INTEGER)')")

    with pytest.raises(SchemaMismatch, match="h42pki db upgrade"):
        await prepare_schema(
            _settings(database), Purpose.COMMAND, actor="cli", migrations_module=FAKE_MIGRATIONS
        )

    assert _backups(database) == []


async def test_failed_migration_names_the_backup(database: Path, fake_migrations: Path) -> None:
    await apply_migrations(FAKE_MIGRATIONS)
    _second_migration(fake_migrations, "ops.RunSQL('SELECT * FROM nowhere')")

    with pytest.raises(MigrationFailed) as failure:
        await prepare_schema(
            _settings(database), Purpose.UPGRADE, actor="cli", migrations_module=FAKE_MIGRATIONS
        )

    (backup,) = _backups(database)
    assert "rolled back" in failure.value.detail and "stays at 0001_initial" in failure.value.detail
    assert backup in failure.value.detail and "h42pki restore" in failure.value.detail


def test_only_sqlite_is_accepted() -> None:
    with pytest.raises(ValidationError, match="only SQLite is supported"):
        Settings(database_url="postgres://user@db:5432/pki")


def test_cli_refuses_a_database_created_before_migrations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "legacy.sqlite3"

    async def legacy() -> None:
        await _open(path)
        await Tortoise.generate_schemas()
        await Tortoise.close_connections()

    asyncio.run(legacy())
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{path.as_posix()}")
    get_settings.cache_clear()

    result = CliRunner().invoke(app, ["profile", "list"])

    assert result.exit_code == 1
    assert "created before migrations" in plain(result) and "Traceback" not in plain(result)


async def test_data_migration_is_part_of_the_transaction(
    database: Path, fake_migrations: Path
) -> None:
    """RunPython (docs/migrations.md): its writes are rolled back with the rest of the migration."""
    await apply_migrations(FAKE_MIGRATIONS)
    await AuditLog.record(actor="t", action="before", object_type="t", object_id="1")
    (fake_migrations / "0002_second.py").write_text(
        "from tortoise import migrations\n"
        "from tortoise.migrations import operations as ops\n\n"
        "async def rename(apps, schema_editor):\n"
        "    AuditLog = apps.get_model('models', 'AuditLog')\n"
        "    await AuditLog.filter(action='before').update(action='after')\n\n"
        "class Migration(migrations.Migration):\n"
        "    dependencies = [('models', '0001_initial')]\n"
        "    operations = [ops.RunPython(rename), ops.RunSQL('SELECT * FROM nowhere')]\n",
        "utf-8",
    )

    with pytest.raises(Exception, match="nowhere"):
        await apply_migrations(FAKE_MIGRATIONS)

    assert await AuditLog.filter(action="before").count() == 1
    assert (await schema_status(FAKE_MIGRATIONS)).pending == ("0002_second",)


SECOND = (
    Path(__file__).parents[2] / "src" / "h42pki" / "migrations" / "0002_acme_order_replacing.py"
)


async def test_0002_on_a_database_at_0001_keeps_the_data(
    database: Path, fake_migrations: Path
) -> None:
    """B61: the real 0002 applied on a database at 0001 that holds ACME orders."""
    await apply_migrations(FAKE_MIGRATIONS)  # 0001 only
    connection = connections.get("default")
    await connection.execute_script("PRAGMA foreign_keys = OFF")  # no account nor certificate
    replaced, other = str(uuid4()), str(uuid4())
    rows = [  # (id, status, replaces, created_at)
        (str(uuid4()), "pending", replaced, "2026-12-01T10:00:00+00:00"),  # older duplicate
        (str(uuid4()), "valid", replaced, "2026-12-02T10:00:00+00:00"),  # most recent: holds it
        (str(uuid4()), "invalid", other, "2026-12-03T10:00:00+00:00"),  # failed: holds nothing
        (str(uuid4()), "ready", None, "2026-12-03T11:00:00+00:00"),
    ]
    for order_id, status, replaces, created in rows:
        await connection.execute_query(
            "INSERT INTO acme_order (id, created_at, updated_at, account_id, profile_id, status, "
            "expires_at, identifiers, replaces_id) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', ?)",
            [order_id, created, created, str(uuid4()), str(uuid4()), status, created, replaces],
        )
    (fake_migrations / SECOND.name).write_text(SECOND.read_text(encoding="utf-8"), "utf-8")

    applied = await apply_migrations(FAKE_MIGRATIONS)

    _, after = await connection.execute_query(
        "SELECT id, status, replaces_id, replacing FROM acme_order ORDER BY created_at"
    )
    assert applied == [SECOND.stem]
    assert [(row["id"], row["status"], row["replaces_id"]) for row in after] == [
        (order_id, status, replaces) for order_id, status, replaces, _ in rows
    ]
    assert [row["replacing"] for row in after] == [None, replaced, None, None]
    with pytest.raises(IntegrityError):  # the database now refuses a second holder
        await connection.execute_query(
            "UPDATE acme_order SET replacing = ? WHERE id = ?", [replaced, rows[0][0]]
        )
