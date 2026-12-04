#!/usr/bin/env bash
# Data scenario (ADR-0023): backup while serving, restore and passphrase change with the server
# stopped, restart with the new passphrase.
#
#   1. one container: root CA with OCSP, two certificates;
#   2. `h42pki backup` in the running container, then a third certificate;
#   3. `restore` refused while the server runs (lock shared through the volume), then stop;
#   4. `podman run --rm` on the same volume: `restore`, then `passphrase change`;
#   5. restart with the new passphrase: it issues, OCSP says good for a certificate of before the
#      backup and unknown for the third one, /health gives the schema version;
#   6. the old passphrase no longer starts the server (exit 2, clear message);
#   7. neither passphrase in the logs, the audit, the database or the backups.
#
# Usage: deploy/data-test.sh [IMAGE]
# Needs podman (or CONTAINER_ENGINE=docker), curl, openssl and python3 (free ports). Standalone:
# its own container names, volume and free ports (B63); everything is removed at the end.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=deploy/engine.sh
. "$ROOT_DIR/deploy/engine.sh"
need_engine
need curl "install curl"
need openssl "install openssl"
need python3 "install python3"

IMAGE="${1:-h42-pki:data}"
NAME="h42pki-data-$$"
VOLUME="$NAME"
WORK="$(mktemp -d)"
HTTP_PORT="$(free_port)"
HTTPS_PORT="$(free_port)"
# Throwaway passphrases, for this run only, in files mounted as the container secret.
OLD_PASSPHRASE="$(openssl rand -hex 24)"
NEW_PASSPHRASE="$(openssl rand -hex 24)"
printf '%s\n' "$OLD_PASSPHRASE" >"$WORK/old-passphrase"
printf '%s\n' "$NEW_PASSPHRASE" >"$WORK/new-passphrase"
# Read by the container user (10001); the files of a Podman secret are 0444 too.
chmod 0644 "$WORK/old-passphrase" "$WORK/new-passphrase"
SECRET=/run/secrets/h42_pki_ca_passphrase

cleanup() {
  "$CONTAINER_ENGINE" rm -f "$NAME-a" "$NAME-b" >/dev/null 2>&1 || true
  "$CONTAINER_ENGINE" volume rm -f "$VOLUME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
die() {
  printf 'FAILED: %s\n' "$*" >&2
  for container in "$NAME-a" "$NAME-b"; do
    "$CONTAINER_ENGINE" logs "$container" 2>&1 | sed "s/^/$container: /" >&2 || true
  done
  exit 1
}
expect() { # expect ACTUAL EXPECTED WHAT
  [ "$1" = "$2" ] || die "$3: expected $2, got ${1:-nothing}"
  printf 'OK  %s: %s\n' "$3" "$1"
}

wait_healthy() {
  local status
  for _ in $(seq 1 60); do
    status="$("$CONTAINER_ENGINE" inspect --format '{{.State.Health.Status}}' "$1" 2>/dev/null || true)"
    [ "$status" = healthy ] && return 0
    sleep 2
  done
  die "$1 is not healthy (status ${status:-none})"
}

# Options shared by every container of the scenario: volume, names, passphrase file $1.
options() {
  # Read-only root file system, a tmpfs /tmp (ADR-0024): a write anywhere else fails the scenario.
  printf '%s\n' --read-only --tmpfs /tmp -v "$VOLUME:/data" -v "$1:$SECRET:ro" \
    -e H42_PKI_SERVER_HOSTNAME=pki.home42.test -e H42_PKI_SERVER_ALT_NAMES=localhost,127.0.0.1
}
serve() { # serve NAME PASSPHRASE-FILE: the server, detached, on the free ports
  local name="$1" file="$2"
  mapfile -t shared < <(options "$file")
  "$CONTAINER_ENGINE" run -d --name "$name" "${shared[@]}" \
    -p "127.0.0.1:$HTTP_PORT:8080" -p "127.0.0.1:$HTTPS_PORT:8443" "$IMAGE" >/dev/null
}
offline() { # offline PASSPHRASE-FILE COMMAND…: a one-off container on the volume (server stopped)
  local file="$1"
  shift
  mapfile -t shared < <(options "$file")
  # The new passphrase file too (a file, not $WORK: the container user cannot enter it).
  "$CONTAINER_ENGINE" run --rm "${shared[@]}" -v "$WORK/new-passphrase:/run/new-passphrase:ro" \
    "$IMAGE" "$@"
}

wait_https() {
  for _ in $(seq 1 30); do
    curl -fs --cacert "$WORK/root.pem" "https://127.0.0.1:$HTTPS_PORT/health" >/dev/null && return 0
    sleep 1
  done
  die "HTTPS does not answer"
}

issue() { # issue CONTAINER NAME: a TLS server certificate from the API; writes $WORK/NAME.pem
  local container="$1" name="$2" token csr id api="https://127.0.0.1:$HTTPS_PORT"
  token="$("$CONTAINER_ENGINE" exec "$container" h42pki token create --name "data-$name-$$" \
    --role operator 2>/dev/null)"
  admin_header "$WORK/.admin-header" "$token"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$WORK/$name.key" -out "$WORK/$name.csr" -subj "/CN=$name.pki.test" \
    -addext "subjectAltName=DNS:$name.pki.test" 2>/dev/null
  csr="$(awk '{printf "%s\\n", $0}' "$WORK/$name.csr")"
  id="$(printf '{"csr_pem": "%s", "profile": "tls_server"}' "$csr" |
    curl -fsS --cacert "$WORK/root.pem" -H @"$WORK/.admin-header" \
      -H 'content-type: application/json' -d @- "$api/api/v1/requests" |
    sed -n 's/.*"certificate_id":"\([^"]*\)".*/\1/p')"
  [ -n "$id" ] || die "issuance of $name"
  curl -fsS --cacert "$WORK/root.pem" -H @"$WORK/.admin-header" -o "$WORK/$name.pem" \
    "$api/api/v1/certificates/$id.pem"
  "$CONTAINER_ENGINE" exec "$container" h42pki token revoke "data-$name-$$" >/dev/null
  rm -f "$WORK/.admin-header"
}

ocsp_status() { # ocsp_status NAME: good, revoked or unknown
  local output
  output="$(openssl ocsp -issuer "$WORK/root.pem" -cert "$WORK/$1.pem" \
    -url "http://127.0.0.1:$HTTP_PORT/ocsp" -CAfile "$WORK/root.pem" 2>&1)" ||
    die "openssl ocsp: $output"
  grep -q "Response verify OK" <<<"$output" || die "OCSP answer not verified: $output"
  sed -n "s|^$WORK/$1.pem: \([a-z]*\)\$|\1|p" <<<"$output"
}

step "build $IMAGE"
"$CONTAINER_ENGINE" build "${BUILD_OPTIONS[@]}" -t "$IMAGE" "$ROOT_DIR"

step "1. root CA with OCSP, two certificates"
serve "$NAME-a" "$WORK/old-passphrase"
wait_healthy "$NAME-a"
"$CONTAINER_ENGINE" exec "$NAME-a" h42pki authority init --name data-root \
  --common-name "Data Test Root CA" --ocsp --public-base-url "http://127.0.0.1:$HTTP_PORT"
"$CONTAINER_ENGINE" exec "$NAME-a" h42pki authority export >"$WORK/root.pem"
wait_https
issue "$NAME-a" first
issue "$NAME-a" second
expect "$(ocsp_status first)" good "OCSP of the first certificate"

step "2. backup while serving, then a third certificate"
"$CONTAINER_ENGINE" exec "$NAME-a" h42pki backup | tee "$WORK/backup.out"
backup="$(sed -n 's|^backup: \(/data/backups/[^ ]*\) .*|\1|p' "$WORK/backup.out")"
[ -n "$backup" ] || die "no backup path in the output"
"$CONTAINER_ENGINE" exec "$NAME-a" h42pki backup verify "$backup"
issue "$NAME-a" third
expect "$(ocsp_status third)" good "OCSP of the third certificate before the restore"

step "3. restore refused while the server runs (lock through the volume), then stop"
if output="$(offline "$WORK/old-passphrase" h42pki restore "$backup" 2>&1)"; then
  die "restore ran while the server was running"
fi
grep -q "the server is running" <<<"$output" || die "unexpected refusal: $output"
echo "OK  refused: the server is running"
"$CONTAINER_ENGINE" stop -t 30 "$NAME-a" >/dev/null

step "4. restore, then passphrase change (one-off containers, server stopped)"
offline "$WORK/old-passphrase" h42pki restore "$backup"
offline "$WORK/old-passphrase" h42pki passphrase change --new-passphrase-file /run/new-passphrase \
  | tee "$WORK/change.out"
grep -q "re-encrypted: private_keys" "$WORK/change.out" || die "passphrase change"

step "5. restart with the new passphrase"
serve "$NAME-b" "$WORK/new-passphrase"
wait_healthy "$NAME-b"
wait_https
expect "$(ocsp_status first)" good "OCSP of a certificate of before the backup"
expect "$(ocsp_status third)" unknown "OCSP of the certificate issued after the backup"
issue "$NAME-b" fourth
expect "$(ocsp_status fourth)" good "OCSP of a new certificate"
schema="$(curl -fsS "http://127.0.0.1:$HTTP_PORT/health" |
  sed -n 's/.*"schema_version":"\([^"]*\)".*/\1/p')"
latest="$(basename "$(ls "$ROOT_DIR"/src/h42pki/migrations/0*.py | sort | tail -n 1)" .py)"
expect "$schema" "$latest" "schema version in /health"

step "6. the old passphrase no longer starts the server"
"$CONTAINER_ENGINE" stop -t 30 "$NAME-b" >/dev/null
set +e
output="$(offline "$WORK/old-passphrase" 2>&1)" # default command: h42pki serve
code=$?
set -e
expect "$code" 2 "exit code of serve with the old passphrase"
grep -q "the passphrase does not open the CA key" <<<"$output" || die "message: $output"
echo "OK  message: the passphrase does not open the CA key of this database"

step "7. no passphrase in the logs, the audit, the database or the backups"
"$CONTAINER_ENGINE" start "$NAME-b" >/dev/null
wait_healthy "$NAME-b"
logs="$("$CONTAINER_ENGINE" logs "$NAME-a" 2>&1; "$CONTAINER_ENGINE" logs "$NAME-b" 2>&1)"
for secret in "$OLD_PASSPHRASE" "$NEW_PASSPHRASE"; do
  grep -qF "$secret" <<<"$logs$output" && die "a passphrase is in the logs"
  "$CONTAINER_ENGINE" exec -i "$NAME-b" python -c "$AUDIT_HAS_SECRET" <<<"$secret" ||
    die "a passphrase is in the audit"
  "$CONTAINER_ENGINE" exec -i "$NAME-b" python -c '
import pathlib, sys
secret = sys.stdin.read().strip().encode()
files = [p for p in pathlib.Path("/data").rglob("*") if p.is_file()]
sys.exit(1 if not secret or any(secret in p.read_bytes() for p in files) else 0)
' <<<"$secret" || die "a passphrase is in a file of /data"
done
"$CONTAINER_ENGINE" exec "$NAME-b" h42pki backup list
echo "OK  no passphrase found"

echo "data-test: all checks passed"
