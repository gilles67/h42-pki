"""Check that a release tag matches the version and the CHANGELOG, and extract its notes.

Used by the release workflow (ADR-0024) and by hand (docs/release.md):

    python scripts/release_check.py --tag v1.0.0 --notes notes.md   # a release
    python scripts/release_check.py                                 # format only (dry run)

Standard library only: it runs before any dependency is installed.
"""

import argparse
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SECTION = re.compile(r"^## \[(?P<version>[^\]]+)\] - (?P<date>.+?)\s*$", re.MULTILINE)
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
UNRELEASED = "non publiée"


class ReleaseError(Exception):
    pass


def project_version(pyproject: str) -> str:
    version = tomllib.loads(pyproject)["project"]["version"]
    if not isinstance(version, str) or not SEMVER.match(version):
        raise ReleaseError(f"pyproject.toml: version {version!r} is not X.Y.Z (SemVer)")
    return version


def section(changelog: str, version: str) -> tuple[str, str]:
    """(date or "non publiée", body) of the section of ``version`` in the CHANGELOG."""
    matches = list(SECTION.finditer(changelog))
    for index, match in enumerate(matches):
        if match["version"] == version:
            end = matches[index + 1].start() if index + 1 < len(matches) else len(changelog)
            body = changelog[match.end() : end]
            # Link references ("[1.0.0]: https://…") at the end belong to no section.
            body = re.sub(r"^\[[^\]]+\]: .*$", "", body, flags=re.MULTILINE)
            return match["date"], body.strip()
    raise ReleaseError(f"CHANGELOG.md: no section '## [{version}] - …'")


def check(pyproject: str, changelog: str, tag: str | None) -> str:
    """The release notes of the version; raises ReleaseError when something does not match."""
    version = project_version(pyproject)
    date, body = section(changelog, version)
    if not body:
        raise ReleaseError(f"CHANGELOG.md: the section of {version} is empty")
    if tag is None:  # dry run: the section may still be "non publiée"
        if date != UNRELEASED and not DATE.match(date):
            raise ReleaseError(f"CHANGELOG.md: '{date}' is neither YYYY-MM-DD nor {UNRELEASED}")
        return body
    if tag != f"v{version}":
        raise ReleaseError(f"tag {tag} does not match the version {version} of pyproject.toml")
    if not DATE.match(date):
        raise ReleaseError(
            f"CHANGELOG.md: the section of {version} must be dated (YYYY-MM-DD), not '{date}'"
        )
    return body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tag", help="the pushed tag, e.g. v1.0.0 (omit for a dry run)")
    parser.add_argument("--notes", type=Path, help="write the notes of the release there")
    args = parser.parse_args(argv)
    try:
        notes = check(
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
            args.tag,
        )
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.notes is not None:
        args.notes.write_text(notes + "\n", encoding="utf-8")
    version = project_version((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    print(f"release {version}: tag, pyproject.toml and CHANGELOG.md agree")
    return 0


if __name__ == "__main__":
    sys.exit(main())
