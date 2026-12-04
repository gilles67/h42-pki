# tortoise-orm: migrations silently drop one foreign key of a cycle between two models

- **Dependency**: tortoise-orm, built-in migrations (`python -m tortoise makemigrations` / `migrate`)
- **Versions checked**: 1.1.7 (pinned in h42-pki at the time), 1.1.9 (latest on 2026-12-04): **present in both**;
  checked again on 2026-12-04 with 1.1.9 pinned in `uv.lock` (lot 7c, after the dependency upgrade): **still
  present** (`authority` created with the single column `id`)
- **Backend**: SQLite (others not checked)
- **Internal reference**: B27 in `docs/etat-des-lieux.md`
- **Upstream status**: not reported yet
- **Severity for h42-pki**: high if it came back: a column disappears from the schema without any error

## Summary

When two models reference each other with foreign keys (A → B and B → A), `makemigrations` writes both fields in
the initial migration, but the SQL that `migrate` runs creates the first table **without** its foreign key
column, and no later operation adds it. `migrate` reports success. The application then fails at run time (or,
worse, a nullable column silently holds nothing).

`generate_schemas()` refuses the same models with `ConfigurationError: Can't create schema due to cyclic fk
references`, so the two code paths disagree: one fails loudly, the other succeeds and loses a column.

## Steps to reproduce

`models.py`:

```python
from tortoise import fields, models


class Authority(models.Model):
    id = fields.IntField(primary_key=True)
    certificate = fields.ForeignKeyField(
        "models.Certificate", null=True, related_name="+", db_constraint=False
    )


class Certificate(models.Model):
    id = fields.IntField(primary_key=True)
    issuer = fields.ForeignKeyField("models.Authority", related_name="issued")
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
  Applying models.0001_initial... OK
$ python -m tortoise -c settings.TORTOISE_ORM sqlmigrate models 0001_initial
CREATE TABLE "authority" (
    "id" INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL
);
CREATE TABLE "certificate" (
    "id" INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    "issuer_id" INT NOT NULL REFERENCES "authority" ("id") ON DELETE CASCADE
);
```

The generated migration file does contain both fields:

```python
(
    (
        "certificate",
        fields.ForeignKeyField(
            "models.Certificate",
            source_field="certificate_id",
            null=True,
            db_constraint=False,
            to_field="id",
            related_name="+",
            on_delete=OnDelete.CASCADE,
        ),
    ),
)
...
(
    (
        "issuer",
        fields.ForeignKeyField(
            "models.Authority",
            source_field="issuer_id",
            db_constraint=True,
            to_field="id",
            related_name="issued",
            on_delete=OnDelete.CASCADE,
        ),
    ),
)
```

## Expected behaviour

Either of:

- the autodetector splits the cycle the way Django does: create `authority` without the field, create
  `certificate`, then an `AddField` for `authority.certificate`; or
- `makemigrations` (or `migrate`) fails with a clear error, as `generate_schemas()` does.

## Actual behaviour

`authority.certificate_id` is never created; `migrate` exits with success. The `db_constraint=False` on one side
does not change the result.

## Workaround in h42-pki

- The model has no cycle any more: the certificate of a CA is `Certificate.authority` (`OneToOneField`, reverse
  accessor `authority.certificate`), so only `Certificate` holds foreign keys towards `Authority` (lot 3).
- Guard tests (lot 7b), which must keep passing even after an upstream fix:
  - `tests/integration/test_migrations.py::test_no_foreign_key_cycle_between_models`: refuses any foreign key
    cycle across tables (self-references such as `Authority.parent` are allowed);
  - `tests/integration/test_migrations.py::test_migrated_schema_is_the_schema_of_the_models`: compares the
    migrated schema with the schema of the models, so a lost column fails the build.

## Regression check between releases

Before each h42-pki release and after each upgrade of tortoise-orm: run the reproduction above with the pinned
version, update "Versions checked", and confirm that both guard tests pass. See `README.md` in this folder.
