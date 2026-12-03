"""Schema migrations (ADR-0023): models without migration, migrated schema, status, rollback."""

import re
import sqlite3
import sys
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from tortoise import Tortoise, connections
from tortoise.migrations.autodetector import MigrationAutodetector

from h42pki.db import config_for_url
from h42pki.errors import SchemaMismatch
from h42pki.services.schema import (
    MIGRATION_TABLE,
    apply_migrations,
    apps_config,
    schema_status,
)

FAKE_MIGRATIONS = "h42pki_test_migrations"
INITIAL = Path(__file__).parents[2] / "src" / "h42pki" / "migrations" / "0001_initial.py"


async def _open(path: Path) -> None:
    await Tortoise.init(config=config_for_url(f"sqlite://{path.as_posix()}"))


@pytest.fixture
async def database(tmp_path: Path) -> AsyncIterator[Path]:
    path = tmp_path / "h42pki.sqlite3"
    await _open(path)
    yield path
    await Tortoise.close_connections()


def _schema(path: Path) -> dict[str, object]:
    """Tables, columns, foreign keys, indexes and table SQL (comments and spacing removed)."""
    with sqlite3.connect(path) as db:
        result: dict[str, object] = {}
        tables = db.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' AND name != ?",
            (MIGRATION_TABLE,),
        ).fetchall()
        for name, sql in tables:
            indexes = []
            for row in db.execute(f"PRAGMA index_list('{name}')"):
                columns = [c[2] for c in db.execute(f"PRAGMA index_info('{row[1]}')")]
                indexes.append((row[2], tuple(columns)))
            result[name] = (
                db.execute(f"PRAGMA table_info('{name}')").fetchall(),
                sorted(db.execute(f"PRAGMA foreign_key_list('{name}')").fetchall()),
                sorted(indexes),
                " ".join(re.sub(r"/\*.*?\*/", "", sql, flags=re.S).split()),
            )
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
    assert empty.pending == ("0001_initial",) and empty.latest == "0001_initial"
    assert applied == ["0001_initial"]
    assert current.up_to_date and current.version == "0001_initial" and not current.pending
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
