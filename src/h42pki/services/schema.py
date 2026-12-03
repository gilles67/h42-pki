"""Database schema: migrations of the "models" app, status and upgrade (ADR-0023).

Tortoise computes the plan (graph of ``h42pki.migrations``, table ``tortoise_migrations``); this
module applies it itself so that each migration **and** its record are one transaction: Tortoise
1.1 records an applied migration outside the transaction of its operations. That uses two private
methods of ``MigrationExecutor`` (``_project_state``, ``_schema_editor``): Tortoise is pinned
below 1.2 and the integration tests cover this path.
"""

import importlib
import pkgutil
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from tortoise import connections
from tortoise.backends.base.client import BaseDBAsyncClient
from tortoise.migrations.executor import MigrationExecutor
from tortoise.migrations.graph import MigrationKey
from tortoise.transactions import in_transaction

from h42pki.db import MIGRATIONS_MODULE, MODEL_MODULES
from h42pki.errors import SchemaMismatch

APP_LABEL = "models"
CONNECTION = "default"
MIGRATION_TABLE = "tortoise_migrations"

LEGACY_MESSAGE = (
    "the database was created before migrations existed (before lot 7b): no compatibility is "
    "kept (ADR-0007, ADR-0023), create it again"
)


def apps_config(migrations_module: str = MIGRATIONS_MODULE) -> dict[str, dict[str, Any]]:
    """The "models" app as the migration executor expects it."""
    return {
        APP_LABEL: {
            "models": MODEL_MODULES,
            "default_connection": CONNECTION,
            "migrations": migrations_module,
        }
    }


def code_migrations(migrations_module: str = MIGRATIONS_MODULE) -> list[str]:
    """Migrations of the code, in order, read without any database (numbered, linear)."""
    package = importlib.import_module(migrations_module)
    return sorted(
        name
        for _, name, is_package in pkgutil.iter_modules(package.__path__)
        if not is_package and name[0] not in "_~"
    )


@dataclass(frozen=True)
class SchemaStatus:
    """Where the database stands against the migrations of the code."""

    applied: tuple[str, ...]  # in the order they were applied
    pending: tuple[str, ...]  # in the code, not applied: in the order they will run
    unknown: tuple[str, ...]  # applied, absent from the code: the database is newer
    legacy: bool  # tables without migration record: created by generate_schemas
    latest: str | None  # last migration of the code

    @property
    def version(self) -> str | None:
        """Schema version of the database: its last applied migration."""
        return self.applied[-1] if self.applied else None

    @property
    def empty(self) -> bool:
        return not self.applied and not self.legacy

    @property
    def newer(self) -> bool:
        return bool(self.unknown)

    @property
    def up_to_date(self) -> bool:
        return bool(self.applied) and not self.pending and not self.unknown and not self.legacy


def _connection() -> BaseDBAsyncClient:
    connection: BaseDBAsyncClient = connections.get(CONNECTION)
    return connection


async def _tables(connection: BaseDBAsyncClient) -> set[str]:
    _, rows = await connection.execute_query(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    )
    return {row["name"] for row in rows}


def _code_plan(executor: MigrationExecutor) -> list[MigrationKey]:
    graph = executor.loader.graph
    plan: list[MigrationKey] = []
    for leaf in graph.leaf_nodes(APP_LABEL):
        for key in graph.forwards_plan(leaf):
            if key not in plan:
                plan.append(key)
    return plan


async def schema_status(migrations_module: str = MIGRATIONS_MODULE) -> SchemaStatus:
    """Status of the open database (Tortoise initialised), without changing anything."""
    connection = _connection()
    executor = MigrationExecutor(connection, apps_config(migrations_module))
    await executor.loader.build_graph()
    tables = await _tables(connection)
    applied = [
        key for key in await executor.recorder.applied_migrations() if key.app_label == APP_LABEL
    ]
    code = _code_plan(executor)
    applied_set = set(applied)
    return SchemaStatus(
        applied=tuple(key.name for key in applied),
        pending=tuple(key.name for key in code if key not in applied_set),
        unknown=tuple(key.name for key in applied if key not in executor.loader.graph.nodes),
        legacy=MIGRATION_TABLE not in tables and bool(tables),
        latest=code[-1].name if code else None,
    )


async def apply_migrations(
    migrations_module: str = MIGRATIONS_MODULE,
    *,
    progress: Callable[[str], object] | None = None,
) -> list[str]:
    """Apply the pending migrations, each one with its record in a single transaction.

    Returns the names applied. A failure rolls back the migration that failed: the database stays
    at the last complete one. Refuses a database that is newer than the code or legacy.
    """
    connection = _connection()
    status = await schema_status(migrations_module)
    if status.legacy:
        raise SchemaMismatch(LEGACY_MESSAGE)
    if status.newer:
        raise SchemaMismatch(newer_message(status))
    executor = MigrationExecutor(connection, apps_config(migrations_module))
    steps = await executor.plan()
    await executor.recorder.ensure_schema(executor._schema_editor(atomic=False))
    applied = set(await executor.recorder.applied_migrations())
    done: list[str] = []
    for step in steps:
        if step.backward:  # never planned without a target; refused all the same
            raise RuntimeError("backward migrations are not supported")
        migration = step.migration
        key = MigrationKey(app_label=migration.app_label, name=migration.name)
        state = await executor._project_state(applied)
        if progress is not None:
            progress(migration.name)
        async with in_transaction(CONNECTION) as client:
            editor = executor._schema_editor(atomic=True)
            editor.client = client
            await migration.apply(state, dry_run=False, schema_editor=editor)
            await client.execute_query(
                f'INSERT INTO "{MIGRATION_TABLE}" ("app", "name", "applied_at") '  # noqa: S608
                "VALUES (?, ?, ?)",
                [key.app_label, key.name, datetime.now(UTC).isoformat()],
            )
        applied.add(key)
        done.append(migration.name)
    return done


async def current_version() -> str | None:
    """Last applied migration of the open database (None without migration table): cheap."""
    try:
        _, rows = await _connection().execute_query(
            f'SELECT "name" FROM "{MIGRATION_TABLE}" WHERE "app" = ? '  # noqa: S608
            'ORDER BY "applied_at" DESC, "id" DESC LIMIT 1',
            [APP_LABEL],
        )
    except Exception:  # no migration table (tests build their schema from the models)
        return None
    return str(rows[0]["name"]) if rows else None


def newer_message(status: SchemaStatus) -> str:
    return (
        f"the database schema ({status.version}) is newer than this version of h42-pki "
        f"(latest migration {status.latest}; unknown: {', '.join(status.unknown)}): "
        "run the version that wrote it, or restore a backup made with this one"
    )
