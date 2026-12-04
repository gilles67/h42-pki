# tortoise-orm: SQLite migrations split SQL on every ";", including inside comments and literals

- **Dependency**: tortoise-orm, built-in migrations, SQLite schema editor
  (`tortoise/migrations/schema_editor/sqlite.py`, `_run_sql`)
- **Versions checked**: 1.1.7 (pinned in h42-pki at the time), 1.1.9 (latest on 2026-12-04): **present in both**;
  checked again on 2026-12-04 with 1.1.9 pinned in `uv.lock` (lot 7c, after the dependency upgrade): **still
  present** (`near "older": syntax error`)
- **Internal reference**: B65 in `docs/etat-des-lieux.md`
- **Upstream status**: not reported yet
- **Severity for h42-pki**: medium: the migration fails loudly (no silent damage), but a harmless docstring is
  enough to break it

## Summary

In atomic mode, the SQLite schema editor runs a migration's SQL statement by statement, using
`sql.split(";")`. The split ignores SQL comments and string literals. The schema editor itself turns a model's
docstring into a table comment (`/* ... */`), so a docstring that contains a semicolon produces an invalid
statement and `migrate` fails. A `RunSQL` operation with a `;` inside a string literal fails the same way.

```python
if self.atomic_migration:
    for statement in sql.split(";"):
        statement = statement.strip()
        if statement:
            await self.client.execute_query(statement)
```

## Steps to reproduce

`models.py`:

```python
from tortoise import fields, models


class Note(models.Model):
    """A note; older ones are kept."""

    id = fields.IntField(primary_key=True)
    text = fields.CharField(max_length=50)
```

`settings.py`:

```python
TORTOISE_ORM = {
    "connections": {"default": "sqlite://db.sqlite3"},
    "apps": {
        "models": {
            "models": ["models"],
            "default_connection": "default",
            "migrations": "migrations",
        }
    },
}
```

```console
$ export PYTHONPATH=.
$ python -m tortoise -c settings.TORTOISE_ORM init
$ python -m tortoise -c settings.TORTOISE_ORM makemigrations
$ python -m tortoise -c settings.TORTOISE_ORM migrate
...
tortoise.exceptions.OperationalError: near "older": syntax error
```

## Expected behaviour

The table is created with its comment. Possible fixes: run each operation's statements separately instead of
splitting a joined script, or split with a tokenizer that skips comments and quoted strings (for instance
`sqlite3.complete_statement` used incrementally), or escape `;` in generated comments.

## Actual behaviour

`OperationalError: near "older": syntax error`; the migration is not applied (it fails before any damage).

## Workaround in h42-pki

- No `;` in model docstrings (the docstring of `Crl` was rewritten) and none in `RunSQL` literals; the rule is
  written in `docs/migrations.md` and `CLAUDE.md`.
- Guard test: `tests/integration/test_migrations.py::test_migrated_schema_is_the_schema_of_the_models` applies
  every migration to an empty database, so a new docstring or `RunSQL` with a `;` fails the build.

## Regression check between releases

Before each h42-pki release and after each upgrade of tortoise-orm: run the reproduction above with the pinned
version, update "Versions checked", and confirm that the guard test passes. See `README.md` in this folder.
