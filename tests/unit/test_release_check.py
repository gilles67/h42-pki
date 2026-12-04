"""scripts/release_check.py (ADR-0024): tag, version and CHANGELOG agree."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _module() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "release_check", ROOT / "scripts/release_check.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["release_check"] = module
    spec.loader.exec_module(module)
    return module


release = _module()

PYPROJECT = '[project]\nname = "h42-pki"\nversion = "1.2.3"\n'
CHANGELOG = """# Changelog

## [1.2.3] - {date}

### Added
- Something new.

## [1.2.2] - 2026-11-01

- Older.

[1.2.3]: https://example.test/compare/v1.2.2...v1.2.3
"""


def test_release_with_a_dated_section() -> None:
    notes = release.check(PYPROJECT, CHANGELOG.format(date="2026-12-24"), "v1.2.3")

    assert notes == "### Added\n- Something new."


def test_dry_run_accepts_an_unreleased_section() -> None:
    notes = release.check(PYPROJECT, CHANGELOG.format(date="non publiée"), None)

    assert "Something new" in notes


@pytest.mark.parametrize(
    ("pyproject", "changelog", "tag", "message"),
    [
        (PYPROJECT, CHANGELOG.format(date="2026-12-24"), "v1.2.4", "does not match the version"),
        (PYPROJECT, CHANGELOG.format(date="non publiée"), "v1.2.3", "must be dated"),
        (PYPROJECT, "# Changelog\n", "v1.2.3", "no section"),
        (PYPROJECT, "## [1.2.3] - 2026-12-24\n\n## [1.2.2] - 2026-11-01\n", "v1.2.3", "empty"),
        ('[project]\nversion = "1.2"\n', CHANGELOG, None, "not X.Y.Z"),
        (PYPROJECT, CHANGELOG.format(date="soon"), None, "neither YYYY-MM-DD"),
    ],
)
def test_refusals(pyproject: str, changelog: str, tag: str | None, message: str) -> None:
    with pytest.raises(release.ReleaseError, match=message):
        release.check(pyproject, changelog, tag)
