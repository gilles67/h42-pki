#!/usr/bin/env bash
# Every scenario of deploy/, one after the other in one session (B63: each one has its own ports,
# names and volumes), as the release workflow runs them (ADR-0024):
#   smoke-test, data-test, then bootstrap + est + scep + acme + revocation on a hierarchy of its
#   own (removed at the end), then hierarchy-test.
# Every container of h42-pki runs with a read-only root file system and a tmpfs /tmp.
#
# Usage: deploy/all-tests.sh
# Needs what the scenarios need: podman with podman-compose >= 1.3 (or CONTAINER_ENGINE=docker),
# curl, openssl, python3; ESTCLIENT=… to add estclient to the EST scenario.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=deploy/engine.sh
. "$HERE/engine.sh"
need_compose
OUT="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="h42pki-scenarios-$$"
started=$SECONDS

cleanup() {
  (cd "$HERE" && "${COMPOSE[@]}" -f compose.yaml down --volumes >/dev/null 2>&1) || true
  rm -rf "$OUT"
}
trap cleanup EXIT

run() { # run SCRIPT ARGS…: one scenario, stopped at the first failure
  printf '\n######## %s\n' "$*"
  "$HERE/$1" "${@:2}"
}

run smoke-test.sh
run data-test.sh
run bootstrap.sh --fresh "$OUT"
for scenario in est-test.sh scep-test.sh acme-test.sh revocation-test.sh; do
  run "$scenario" "$OUT"
done
cleanup
unset COMPOSE_PROJECT_NAME # hierarchy-test.sh names its own project
run hierarchy-test.sh

printf '\nall-tests: every scenario passed in %d s\n' "$((SECONDS - started))"
