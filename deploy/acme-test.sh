#!/usr/bin/env bash
# ACME (RFC 8555, ADR-0020) on the issuing CA of the example hierarchy, after deploy/bootstrap.sh,
# with lego and certbot in containers on the network of the hierarchy (they trust the root):
#   1. every ACME route answers 404 until `h42pki config set acme.enabled true`;
#   2. http-01 with lego (the client answers on port 80 as www.pki.test);
#   3. http-01 with certbot --standalone (certbot.pki.test);
#   4. dns-01 and a wildcard with lego, through pebble-challtestsrv (acme.dns_resolvers);
#   5. an IP address in http-01 (RFC 8738) with lego;
#   6. manual approval (acme.manual_approval): lego waits, `h42pki request approve`, certificate;
#   7. `lego certificates revoke`, then `openssl ocsp` says revoked;
#   8. renewal information (ARI, RFC 9773): `lego run` leaves a valid certificate alone and renews
#      the revoked one at once, with `replaces` recorded by the server;
#   9. keyChange: `lego accounts keyrollover`, then the account works with its new key only;
#  10. external account binding: with acme.require_eab, lego is refused without EAB, then lego
#      and certbot open accounts with a key of `h42pki acme eab create`;
#  11. no private key, HMAC key, challenge token or unused nonce in the logs of the container.
# Between 5 and 6 (ADR-0021): the IP address refused once in acme.validation_denied_networks
# (rejectedIdentifier, no retry), and a second order refused with acme.new_orders_per_hour = 1.
#
# Usage: deploy/acme-test.sh [OUTPUT_DIRECTORY]   (the directory given to bootstrap.sh)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=deploy/engine.sh
. "$HERE/engine.sh"
need_compose
need curl "install curl"
need openssl "install openssl"
OUT="$(cd "${1:-$HERE/out}" && pwd)"
load_hierarchy "$OUT" # ports and compose project of bootstrap.sh (B63)
ISSUING_HTTP_PORT="${ISSUING_HTTP_PORT:-18083}"
ISSUING_HTTPS_PORT="${ISSUING_HTTPS_PORT:-18443}"
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$HERE")}"
NETWORK="${PROJECT}_pki"
LEGO_IMAGE="${LEGO_IMAGE:-docker.io/goacme/lego:v5.8.1}"
CERTBOT_IMAGE="${CERTBOT_IMAGE:-docker.io/certbot/certbot:v5.10.0}"
CHALLTESTSRV_IMAGE="${CHALLTESTSRV_IMAGE:-ghcr.io/letsencrypt/pebble-challtestsrv:2.8.0}"
SERVER="https://issuing.pki.test:8443/acme"
OCSP="http://127.0.0.1:$ISSUING_HTTP_PORT/ocsp"
DNS="acme-dns-$PROJECT"
cd "$HERE"

compose() { "${COMPOSE[@]}" -f compose.yaml "$@"; }
pki() { compose exec -T issuing h42pki "$@" </dev/null; }
step() { printf '\n== %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}
expect() { # expect ACTUAL EXPECTED WHAT
  [ "$1" = "$2" ] || fail "$3: expected $2, got ${1:-nothing}"
  printf 'OK  %s: %s\n' "$3" "$1"
}

[ -s "$OUT/root.pem" ] || fail "$OUT/root.pem not found: run deploy/bootstrap.sh first"
WORK="$OUT/acme"
rm -rf "$WORK"
mkdir -p "$WORK"
cp "$OUT/root.pem" "$WORK/root.pem"

cleanup() {
  "$CONTAINER_ENGINE" rm -f -t 0 "$DNS" "acme-ip-$PROJECT" "acme-limited-$PROJECT" \
    >/dev/null 2>&1 || true
  pki config unset acme.manual_approval >/dev/null 2>&1 || true
  pki config unset acme.require_eab >/dev/null 2>&1 || true
  pki config unset acme.validation_denied_networks >/dev/null 2>&1 || true
  pki config unset acme.new_orders_per_hour >/dev/null 2>&1 || true
}
trap cleanup EXIT

lego() { # lego NAME ALIAS ARGS...: lego in a container answering as ALIAS on the network
  local name="$1" alias="$2"
  shift 2
  "$CONTAINER_ENGINE" run --rm -i --network "$NETWORK" --network-alias "$alias" \
    -v "$WORK:/work:Z" -e LEGO_CA_CERTIFICATES=/work/root.pem "$LEGO_IMAGE" \
    "$@" --path "/work/$name" --log.format text
}
lego_run() { # lego_run NAME ALIAS [PROFILE] ARGS...: obtain a certificate
  local name="$1" alias="$2"
  shift 2
  lego "$name" "$alias" run --server "$SERVER/directory" --accept-tos --email "admin@pki.test" \
    "$@"
}
check() { # check FILE: issued by the issuing CA, chained to the root, its SANs and dates
  openssl verify -CAfile "$WORK/root.pem" -untrusted "$OUT/chain.pem" "$1"
  openssl x509 -in "$1" -noout -issuer -dates -ext subjectAltName
}

sql() { # sql QUERY: one value per line, from the database of the issuing CA
  compose exec -T issuing python3 -c "
import sqlite3, sys
for row in sqlite3.connect('/data/h42pki.sqlite3').execute(sys.argv[1]):
    print(*row)
" "$1" </dev/null
}

step "ACME is disabled by default"
pki config unset acme.enabled >/dev/null
code="$(curl -sk -o /dev/null -w '%{http_code}' \
  "https://127.0.0.1:$ISSUING_HTTPS_PORT/acme/directory")"
expect "$code" 404 "directory before acme.enabled"
pki config set acme.enabled true
pki config set acme.retry_after_seconds 2 >/dev/null # the manual approval below polls quickly
curl -sk --cacert "$WORK/root.pem" "https://127.0.0.1:$ISSUING_HTTPS_PORT/acme/directory"
echo

step "http-01 with lego (www.pki.test)"
lego_run lego www.pki.test --domains www.pki.test --http 2>&1 | grep -E "validated|responded|ERROR"
check "$WORK/lego/certificates/www.pki.test.crt"
days="$(($(date -d "$(openssl x509 -in "$WORK/lego/certificates/www.pki.test.crt" -noout \
  -enddate | cut -d= -f2)" +%s) / 86400 - $(date +%s) / 86400))"
expect "$((days >= 46 && days <= 47))" 1 "tls_server validity of about 47 days ($days)"

step "http-01 with certbot --standalone (certbot.pki.test)"
"$CONTAINER_ENGINE" run --rm --network "$NETWORK" --network-alias certbot.pki.test \
  -v "$WORK:/work:Z" -e REQUESTS_CA_BUNDLE=/work/root.pem "$CERTBOT_IMAGE" certonly \
  --standalone --non-interactive --agree-tos -m admin@pki.test --server "$SERVER/directory" \
  -d certbot.pki.test --config-dir /work/certbot --work-dir /work/certbot/work \
  --logs-dir /work/certbot/logs 2>&1 | grep -E "Successfully|Certificate is saved|error" || true
check "$WORK/certbot/live/certbot.pki.test/cert.pem"

step "dns-01 and a wildcard with lego (pebble-challtestsrv)"
"$CONTAINER_ENGINE" rm -f "$DNS" >/dev/null 2>&1 || true
"$CONTAINER_ENGINE" run -d --name "$DNS" --network "$NETWORK" "$CHALLTESTSRV_IMAGE" \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" >/dev/null
dns_ip="$("$CONTAINER_ENGINE" inspect "$DNS" --format \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
[ -n "$dns_ip" ] || fail "no address for the DNS test server"
pki config set acme.dns_resolvers "[\"$dns_ip:8053\"]"
# lego's exec provider: `hook present|cleanup FQDN VALUE` → the management API of challtestsrv.
cat >"$WORK/dns-hook.sh" <<EOF
#!/bin/sh
case "\$1" in
  present) wget -q -O - --post-data "{\"host\":\"\$2\",\"value\":\"\$3\"}" http://$DNS:8055/set-txt ;;
  cleanup) wget -q -O - --post-data "{\"host\":\"\$2\"}" http://$DNS:8055/clear-txt ;;
esac
EOF
chmod 0755 "$WORK/dns-hook.sh"
"$CONTAINER_ENGINE" run --rm --network "$NETWORK" -v "$WORK:/work:Z" \
  -e LEGO_CA_CERTIFICATES=/work/root.pem -e EXEC_PATH=/work/dns-hook.sh \
  -e EXEC_SEQUENCE_INTERVAL=1 "$LEGO_IMAGE" \
  run --server "$SERVER/directory" --accept-tos --email admin@pki.test \
  --domains '*.wild.pki.test' --domains wild.pki.test --dns exec \
  --dns.resolvers "$dns_ip:8053" --dns.propagation.wait 1s \
  --path /work/wild --log.format text 2>&1 | grep -E "validated|responded|ERROR"
check "$WORK/wild/certificates/_.wild.pki.test.crt"
openssl x509 -in "$WORK/wild/certificates/_.wild.pki.test.crt" -noout -ext subjectAltName |
  grep -q 'DNS:\*.wild.pki.test' || fail "no wildcard in the certificate"
printf 'OK  wildcard *.wild.pki.test issued through dns-01\n'

step "an IP address in http-01 (RFC 8738)"
"$CONTAINER_ENGINE" rm -f "acme-ip-$PROJECT" >/dev/null 2>&1 || true
"$CONTAINER_ENGINE" run -d --name "acme-ip-$PROJECT" --network "$NETWORK" -v "$WORK:/work:Z" \
  -e LEGO_CA_CERTIFICATES=/work/root.pem --entrypoint sleep "$LEGO_IMAGE" 300 >/dev/null
ip="$("$CONTAINER_ENGINE" inspect "acme-ip-$PROJECT" --format \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
"$CONTAINER_ENGINE" exec "acme-ip-$PROJECT" /lego run --server "$SERVER/directory" --accept-tos \
  --email admin@pki.test --domains "$ip" --http --path /work/ip --log.format text 2>&1 |
  grep -E "validated|responded|ERROR"
check "$WORK/ip/certificates/$ip.crt"
openssl x509 -in "$WORK/ip/certificates/$ip.crt" -noout -ext subjectAltName |
  grep -q "IP Address:$ip" || fail "no IP address in the certificate"
printf 'OK  IP address %s issued through http-01\n' "$ip"

step "outbound validation policy: the same IP address refused (acme.validation_denied_networks)"
pki config set acme.validation_denied_networks "[\"$ip/32\"]" >/dev/null
if "$CONTAINER_ENGINE" exec "acme-ip-$PROJECT" /lego run --server "$SERVER/directory" \
  --accept-tos --email admin@pki.test --domains "$ip" --http --path /work/ip-denied \
  --log.format text >"$WORK/ip-denied.log" 2>&1; then
  fail "a challenge to a denied network was validated"
fi
pki config unset acme.validation_denied_networks >/dev/null
grep -q "rejectedIdentifier" "$WORK/ip-denied.log" ||
  fail "no rejectedIdentifier: $(tail -3 "$WORK/ip-denied.log")"
expect "$(sql "SELECT count(*) FROM acme_challenge WHERE status = 'invalid' AND attempts = 1 \
  AND error LIKE '%rejectedIdentifier%'")" 1 "challenge invalid at the first attempt"
printf 'OK  challenge to %s refused by acme.validation_denied_networks, not retried\n' "$ip"
"$CONTAINER_ENGINE" rm -f -t 0 "acme-ip-$PROJECT" >/dev/null

step "rate limit: acme.new_orders_per_hour = 1 for a new account"
pki config set acme.new_orders_per_hour 1 >/dev/null
lego_run limited limited.pki.test --domains limited.pki.test --http 2>&1 |
  grep -E "validated|responded|ERROR"
check "$WORK/limited/certificates/limited.pki.test.crt"
# lego honours Retry-After (about an hour here) and retries: stopped once refused.
"$CONTAINER_ENGINE" run -d --name "acme-limited-$PROJECT" --network "$NETWORK" \
  --network-alias limited2.pki.test -v "$WORK:/work:Z" -e LEGO_CA_CERTIFICATES=/work/root.pem \
  "$LEGO_IMAGE" run --server "$SERVER/directory" --accept-tos --email admin@pki.test \
  --domains limited2.pki.test --http --path /work/limited --log.format text >/dev/null
refused=""
for _ in $(seq 1 30); do
  if "$CONTAINER_ENGINE" logs "acme-limited-$PROJECT" 2>&1 | grep -q "rateLimited"; then
    refused=yes
    break
  fi
  sleep 1
done
"$CONTAINER_ENGINE" logs "acme-limited-$PROJECT" >"$WORK/limited2.log" 2>&1 || true
"$CONTAINER_ENGINE" rm -f -t 0 "acme-limited-$PROJECT" >/dev/null
pki config unset acme.new_orders_per_hour >/dev/null
[ -n "$refused" ] || fail "no rateLimited: $(tail -3 "$WORK/limited2.log")"
[ ! -e "$WORK/limited/certificates/limited2.pki.test.crt" ] ||
  fail "a second order was accepted beyond acme.new_orders_per_hour"
grep -o "rateLimited :: [^\"]*" "$WORK/limited2.log" | head -1
printf 'OK  second order refused with rateLimited\n'

step "manual approval (acme.manual_approval): lego waits for h42pki request approve"
pki config set acme.manual_approval true >/dev/null
lego_run manual manual.pki.test --domains manual.pki.test --http --cert.timeout 120 \
  >"$WORK/manual.log" 2>&1 &
lego_pid=$!
id=""
for _ in $(seq 1 60); do
  id="$(pki request list --status pending | awk '$4 == "acme" {print $1; exit}')"
  [ -n "$id" ] && break
  sleep 1
done
[ -n "$id" ] || fail "no pending ACME request"
pki request list --status pending
sleep 3 # lego is polling the processing order
pki request approve "$id" >/dev/null
wait "$lego_pid" || {
  cat "$WORK/manual.log"
  fail "lego did not get the approved certificate"
}
pki config unset acme.manual_approval >/dev/null
grep -E "validated|responded" "$WORK/manual.log"
check "$WORK/manual/certificates/manual.pki.test.crt"

step "lego certificates revoke, then openssl ocsp"
# The issuing CA: first certificate of the bundle lego wrote next to the certificate.
openssl x509 -in "$WORK/lego/certificates/www.pki.test.issuer.crt" -out "$WORK/issuing.pem"
ocsp_status() { # ocsp_status CERTIFICATE: good, revoked or unknown, verified answer
  local output
  output="$(openssl ocsp -issuer "$WORK/issuing.pem" -cert "$1" -url "$OCSP" \
    -CAfile "$WORK/root.pem" -verify_other "$OUT/chain.pem" -no_nonce 2>&1)" ||
    fail "openssl ocsp: $output"
  grep -q "Response verify OK" <<<"$output" || fail "OCSP answer not verified: $output"
  awk -F': ' '/\.crt: /{print $2; exit}' <<<"$output"
}
expect "$(ocsp_status "$WORK/lego/certificates/www.pki.test.crt")" good "OCSP before revocation"
lego lego www.pki.test certificates revoke --server "$SERVER/directory" --email admin@pki.test \
  --cert.name www.pki.test --reason 4 --keep 2>&1 | grep -iE "revok|ERROR"
expect "$(ocsp_status "$WORK/lego/certificates/www.pki.test.crt")" revoked "OCSP after revokeCert"

fingerprint() { openssl x509 -in "$1" -noout -fingerprint -sha256; }

step "renewal information (ARI): lego renews the revoked certificate only"
manual_before="$(fingerprint "$WORK/manual/certificates/manual.pki.test.crt")"
lego_run manual manual.pki.test --domains manual.pki.test --http --no-random-sleep 2>&1 |
  grep -iE "renew|skip|ari|ERROR" | head -3 || true
expect "$(fingerprint "$WORK/manual/certificates/manual.pki.test.crt")" "$manual_before" \
  "valid certificate left alone (window not reached)"
www_before="$(fingerprint "$WORK/lego/certificates/www.pki.test.crt")"
lego_run lego www.pki.test --domains www.pki.test --http --no-random-sleep 2>&1 |
  grep -iE "renew|ari|validated|responded|ERROR" | head -5
[ "$(fingerprint "$WORK/lego/certificates/www.pki.test.crt")" != "$www_before" ] ||
  fail "the revoked certificate was not renewed"
printf 'OK  revoked certificate renewed at once (suggested window in the past)\n'
expect "$(sql "SELECT count(*) FROM acme_order WHERE replaces_id IS NOT NULL")" 1 \
  "orders recorded with replaces"

step "keyChange: lego accounts keyrollover"
account_before="$(sql "SELECT jwk_thumbprint FROM acme_account ORDER BY created_at LIMIT 1")"
# keyrollover asks for a confirmation on the console.
printf 'y\n' | lego lego www.pki.test accounts keyrollover --server "$SERVER/directory" \
  --email admin@pki.test --key-type EC384 2>&1 | grep -iE "roll|key|ERROR" | head -3
account_after="$(sql "SELECT jwk_thumbprint FROM acme_account ORDER BY created_at LIMIT 1")"
[ "$account_after" != "$account_before" ] || fail "the key of the account did not change"
printf 'OK  account key changed: %s -> %s\n' "$account_before" "$account_after"
lego_run lego www.pki.test --domains www.pki.test --http --renew-force --no-random-sleep 2>&1 |
  grep -E "validated|responded|ERROR"
expect "$(sql "SELECT count(*) FROM audit_log WHERE action = 'acme.account.key_change'")" 1 \
  "keyChange audited"

step "external account binding: acme.require_eab"
pki config set acme.require_eab true
if lego_run noeab noeab.pki.test --domains noeab.pki.test --http >"$WORK/noeab.log" 2>&1; then
  fail "an account was opened without EAB"
fi
# lego reads meta.externalAccountRequired in the directory and stops before newAccount (the
# server's own externalAccountRequired answer is covered by tests/integration/test_acme_6b.py).
grep -oE "requires External Account Binding|externalAccountRequired" "$WORK/noeab.log" |
  head -1 || fail "no EAB requirement: $(tail -3 "$WORK/noeab.log")"
eab="$(pki acme eab create --description "acme-test lego" 2>/dev/null)"
eab_kid="$(awk '$1 == "kid" {print $2}' <<<"$eab")"
eab_key="$(awk '$1 == "hmac_key" {print $2}' <<<"$eab")"
[ -n "$eab_kid" ] && [ -n "$eab_key" ] || fail "no EAB key created"
lego_run eab eab.pki.test --domains eab.pki.test --http --eab --eab.kid "$eab_kid" \
  --eab.hmac "$eab_key" 2>&1 | grep -E "validated|responded|ERROR"
check "$WORK/eab/certificates/eab.pki.test.crt"
if lego_run eab2 eab2.pki.test --domains eab2.pki.test --http --eab --eab.kid "$eab_kid" \
  --eab.hmac "$eab_key" >"$WORK/eab2.log" 2>&1; then
  fail "a single-use EAB key was accepted twice"
fi
printf 'OK  the single-use EAB key is refused the second time\n'
fleet="$(pki acme eab create --reusable --description "acme-test certbot" 2>/dev/null)"
fleet_kid="$(awk '$1 == "kid" {print $2}' <<<"$fleet")"
fleet_key="$(awk '$1 == "hmac_key" {print $2}' <<<"$fleet")"
"$CONTAINER_ENGINE" run --rm --network "$NETWORK" --network-alias certbot-eab.pki.test \
  -v "$WORK:/work:Z" -e REQUESTS_CA_BUNDLE=/work/root.pem "$CERTBOT_IMAGE" certonly \
  --standalone --non-interactive --agree-tos -m admin@pki.test --server "$SERVER/directory" \
  --eab-kid "$fleet_kid" --eab-hmac-key "$fleet_key" -d certbot-eab.pki.test \
  --config-dir /work/certbot-eab --work-dir /work/certbot-eab/work \
  --logs-dir /work/certbot-eab/logs 2>&1 | grep -E "Successfully|Certificate is saved|error" || true
check "$WORK/certbot-eab/live/certbot-eab.pki.test/cert.pem"
expect "$(sql "SELECT count(*) FROM acme_account WHERE eab_credential_id IS NOT NULL")" 2 \
  "accounts opened with an EAB key (lego, certbot)"
pki acme eab list

step "no private key, no HMAC key, no token, no unused nonce in the logs of the container"
logs="$(compose logs issuing 2>&1)"
secrets="$(compose exec -T issuing python3 -c '
import sqlite3
db = sqlite3.connect("/data/h42pki.sqlite3")
for table, column in (("acme_challenge", "token"), ("acme_nonce", "value")):
    for (value,) in db.execute(f"SELECT {column} FROM {table}"):
        print(value)
' </dev/null)"
secrets="$(printf '%s\n%s\n%s' "$secrets" "$eab_key" "$fleet_key")"
count=0
while read -r secret; do
  [ -n "$secret" ] || continue
  count=$((count + 1))
  if grep -qF -- "$secret" <<<"$logs"; then fail "a token, a nonce or a key is in the logs"; fi
done <<<"$secrets"
if grep -q "PRIVATE KEY" <<<"$logs"; then fail "a private key is in the logs"; fi
printf 'OK  none of %d tokens, nonces, HMAC keys; no private key; %d lines of logs\n' \
  "$count" "$(wc -l <<<"$logs")"
audit="$(sql "SELECT details FROM audit_log")"
for key in "$eab_key" "$fleet_key"; do
  if grep -qF -- "$key" <<<"$audit"; then fail "an HMAC key is in the audit"; fi
done
printf 'OK  no HMAC key in %d audit entries\n' "$(wc -l <<<"$audit")"
pki acme account list

printf '\nacme-test: all checks passed\n'
