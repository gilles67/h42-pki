#!/usr/bin/env bash
# pip-audit on the locked runtime dependencies (uv.lock, without the dev group), ADR-0024.
# Fails on any known vulnerability, except those listed in .pip-audit-ignore: one ID per line,
# followed by `# why it does not apply to h42-pki` (a line without a justification is refused).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PIP_AUDIT_VERSION="${PIP_AUDIT_VERSION:-2.10.1}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ignored=()
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in '' | '#'*) continue ;; esac
  id="${line%%#*}"
  id="${id//[[:space:]]/}"
  if [ "$id" = "$line" ] || [ -z "${line#*#}" ]; then
    echo "error: .pip-audit-ignore: '$line' has no justification (ID  # why)" >&2
    exit 2
  fi
  ignored+=(--ignore-vuln "$id")
done <"$ROOT/.pip-audit-ignore"

cd "$ROOT"
uv export --frozen --no-dev --no-emit-project --format requirements-txt >"$WORK/requirements.txt"
uvx "pip-audit==$PIP_AUDIT_VERSION" --requirement "$WORK/requirements.txt" --require-hashes \
  --disable-pip --progress-spinner off "${ignored[@]}"
