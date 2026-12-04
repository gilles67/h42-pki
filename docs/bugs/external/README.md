# External bugs

Bugs found in third-party dependencies while developing h42-pki. Each note is written so that it can be
reported upstream as it is, and records how h42-pki works around the bug.

| Note | Dependency | Versions checked | Internal ref. | Upstream status |
|---|---|---|---|---|
| [tortoise-orm-fk-cycle-column-dropped.md](tortoise-orm-fk-cycle-column-dropped.md) | tortoise-orm (migrations) | 1.1.7, 1.1.9 (pinned, 2026-12-04): present | B27 | not reported yet |
| [tortoise-orm-sqlite-statement-split.md](tortoise-orm-sqlite-statement-split.md) | tortoise-orm (migrations, SQLite) | 1.1.7, 1.1.9 (pinned, 2026-12-04): present | B65 | not reported yet |

## Regression check between releases

**Before every h42-pki release, and whenever a dependency listed here is upgraded**, check each open note again:

1. Run its minimal reproduction (section "Steps to reproduce") with the version of the dependency pinned in
   `uv.lock`.
2. Record the result in the note ("Versions checked" and the table above): still present, or fixed upstream.
3. If the bug is fixed upstream, the workaround may be removed in a later change, but **keep the guard tests**
   listed in the note: they protect the database schema of existing installations.
4. Whatever the result, the guard tests listed in each note must pass (`make check`).

A note is closed (moved to the "Closed" section below) only once the fix is released upstream, the pinned
version includes it, and the reproduction passes.

## Closed

None.
