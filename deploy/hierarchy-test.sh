#!/usr/bin/env bash
# Three-level hierarchy from end to end (lot 7c), standalone: its own compose project, free ports,
# a temporary output directory, everything removed at the end, success or not.
#
#   1. root -> intermediate -> issuing by federation (deploy/bootstrap.sh), every CA with --crl
#      --ocsp; the intermediate lives 3 days only, the issuing CA is invited for 30 days: its
#      certificate is cut to the end of the intermediate (sub_ca truncation, audited);
#   2. a leaf by the admin API (validity_truncated: true, ends with the chain) and one by ACME
#      (lego, http-01), both ending with the intermediate;
#   3. `openssl verify -crl_check_all` of the whole chain, OCSP good at each level;
#   4. the intermediate revokes the issuing CA: OCSP revoked at the intermediate, the issuing CA
#      sees it (`authority check-parent`) and refuses to issue, the chain no longer verifies.
#
# Usage: deploy/hierarchy-test.sh
# Needs podman with podman-compose >= 1.3 (or CONTAINER_ENGINE=docker), curl, openssl, python3.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=deploy/engine.sh
. "$HERE/engine.sh"
need_compose
need curl "install curl"
need openssl "install openssl"
need python3 "install python3"
LEGO_IMAGE="${LEGO_IMAGE:-docker.io/goacme/lego:v5.8.1}"
OUT="$(mktemp -d)"
export COMPOSE_PROJECT_NAME="h42pki-hierarchy-$$"
NETWORK="${COMPOSE_PROJECT_NAME}_pki"
cd "$HERE"

compose() { "${COMPOSE[@]}" -f compose.yaml "$@"; }
pki() { # pki SERVICE ARGS…: the CLI of one CA
  local service="$1"
  shift
  compose exec -T "$service" h42pki "$@" </dev/null
}
step() { printf '\n== %s\n' "$*"; }
fail() {
  printf 'FAILED: %s\n' "$*" >&2
  exit 1
}
expect() { # expect ACTUAL EXPECTED WHAT
  [ "$1" = "$2" ] || fail "$3: expected $2, got ${1:-nothing}"
  printf 'OK  %s: %s\n' "$3" "$1"
}
cleanup() {
  "$CONTAINER_ENGINE" rm -f -t 0 "lego-$COMPOSE_PROJECT_NAME" >/dev/null 2>&1 || true
  compose down --volumes >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

end_of() { openssl x509 -in "$1" -noout -enddate | cut -d= -f2; } # end_of PEM

step "1. three levels by federation, the intermediate for 3 days"
INTERMEDIATE_VALIDITY_DAYS=3 ISSUING_VALIDITY_DAYS=30 "$HERE/bootstrap.sh" --fresh "$OUT"
load_hierarchy "$OUT"
pki intermediate authority export >"$OUT/intermediate.pem"
pki issuing authority export >"$OUT/issuing.pem"
expect "$(end_of "$OUT/issuing.pem")" "$(end_of "$OUT/intermediate.pem")" \
  "issuing CA (invited for 30 days) ends with the intermediate"
truncated="$(compose exec -T intermediate python3 -c "
import json, sqlite3
rows = sqlite3.connect('/data/h42pki.sqlite3').execute(
    \"SELECT details FROM audit_log WHERE action = 'certificate.issue'\").fetchall()
print(any(json.loads(d).get('profile') == 'sub_ca' and json.loads(d)['validity_truncated']
          for (d,) in rows))
" </dev/null)"
expect "$truncated" True "sub_ca truncation in the audit of the intermediate"
expect "$(end_of "$OUT/leaf.pem")" "$(end_of "$OUT/intermediate.pem")" \
  "leaf of bootstrap.sh ends with the intermediate"

step "2. a leaf by the admin API, one by ACME"
API="https://127.0.0.1:$ISSUING_HTTPS_PORT"
HEADER="$OUT/.admin-header"
TOKEN_NAME="hierarchy-$$"
token="$(pki issuing token create --name "$TOKEN_NAME" --role operator 2>/dev/null)"
admin_header "$HEADER" "$token"
unset token
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$OUT/api.key" -out "$OUT/api.csr" -subj "/CN=api.pki.test" \
  -addext "subjectAltName=DNS:api.pki.test" 2>/dev/null
answer="$(printf '{"csr_pem": "%s", "profile": "tls_server"}' \
  "$(awk '{printf "%s\\n", $0}' "$OUT/api.csr")" |
  curl -fsS --cacert "$OUT/root.pem" -H @"$HEADER" -H 'content-type: application/json' -d @- \
    "$API/api/v1/requests")"
grep -q '"validity_truncated":true' <<<"$answer" || fail "validity_truncated not reported: $answer"
echo "OK  validity_truncated: true in the answer of the admin API"
id="$(sed -n 's/.*"certificate_id":"\([^"]*\)".*/\1/p' <<<"$answer")"
curl -fsS --cacert "$OUT/root.pem" -H @"$HEADER" -o "$OUT/api.pem" \
  "$API/api/v1/certificates/$id.pem"
expect "$(end_of "$OUT/api.pem")" "$(end_of "$OUT/intermediate.pem")" "API leaf end"

pki issuing config set acme.enabled true >/dev/null
mkdir -p "$OUT/acme"
cp "$OUT/root.pem" "$OUT/acme/root.pem"
chmod -R a+rwX "$OUT/acme" # written by the user of the lego image
"$CONTAINER_ENGINE" run --rm --name "lego-$COMPOSE_PROJECT_NAME" --network "$NETWORK" \
  --network-alias acme.pki.test -v "$OUT/acme:/work:Z" -e LEGO_CA_CERTIFICATES=/work/root.pem \
  "$LEGO_IMAGE" run --server https://issuing.pki.test:8443/acme/directory --accept-tos \
  --email admin@pki.test --domains acme.pki.test --http --path /work/lego --log.format text \
  2>&1 | grep -E "validated|ERROR" || true
ACME_LEAF="$OUT/acme/lego/certificates/acme.pki.test.crt"
[ -s "$ACME_LEAF" ] || fail "lego did not obtain a certificate"
openssl x509 -in "$ACME_LEAF" -out "$OUT/acme.pem" # the leaf only (lego saves the chain)
expect "$(end_of "$OUT/acme.pem")" "$(end_of "$OUT/intermediate.pem")" "ACME leaf end"

step "3. the whole chain with every CRL, OCSP at each level"
crls() {
  local name port
  : >"$OUT/crls.pem"
  for name in root intermediate issuing; do
    case "$name" in
      root) port="$ROOT_HTTP_PORT" ;;
      intermediate) port="$INTERMEDIATE_HTTP_PORT" ;;
      issuing) port="$ISSUING_HTTP_PORT" ;;
    esac
    curl -fsS "http://127.0.0.1:$port/crl/$name.crl" | openssl crl -inform DER >>"$OUT/crls.pem"
  done
}
verify() { # verify NAME: the leaf against the root, the chain and the three CRLs
  openssl verify -CAfile "$OUT/root.pem" -untrusted "$OUT/chain.pem" -CRLfile "$OUT/crls.pem" \
    -crl_check_all "$OUT/$1.pem" 2>&1
}
ocsp() { # ocsp CERTIFICATE ISSUER HTTP_PORT: good, revoked or unknown
  local output
  output="$(openssl ocsp -issuer "$OUT/$2.pem" -cert "$OUT/$1.pem" \
    -url "http://127.0.0.1:$3/ocsp" -CAfile "$OUT/root.pem" -verify_other "$OUT/chain.pem" 2>&1)" ||
    fail "openssl ocsp: $output"
  grep -q "Response verify OK" <<<"$output" || fail "OCSP answer not verified: $output"
  sed -n "s|^$OUT/$1.pem: \([a-z]*\)\$|\1|p" <<<"$output"
}
crls
for leaf in api acme; do
  verify "$leaf" || fail "$leaf does not verify with every CRL"
done
echo "OK  both leaves verify up to the root with every CRL"
expect "$(ocsp intermediate root "$ROOT_HTTP_PORT")" good "OCSP of the intermediate (root)"
expect "$(ocsp issuing intermediate "$INTERMEDIATE_HTTP_PORT")" good \
  "OCSP of the issuing CA (intermediate)"
expect "$(ocsp api issuing "$ISSUING_HTTP_PORT")" good "OCSP of the API leaf (issuing)"
expect "$(ocsp acme issuing "$ISSUING_HTTP_PORT")" good "OCSP of the ACME leaf (issuing)"

step "4. the intermediate revokes the issuing CA"
pki issuing authority check-parent
pki intermediate federation revoke-child issuing --reason key_compromise
expect "$(ocsp issuing intermediate "$INTERMEDIATE_HTTP_PORT")" revoked \
  "OCSP of the issuing CA (intermediate)"
if pki issuing authority check-parent; then fail "check-parent does not see the revocation"; fi
expect "$(pki issuing authority status | sed -n 's/^Status *//p')" revoked "issuing CA status"
code="$(printf '{"csr_pem": "%s", "profile": "tls_server"}' \
  "$(awk '{printf "%s\\n", $0}' "$OUT/api.csr")" |
  curl -s -o /dev/null -w '%{http_code}' --cacert "$OUT/root.pem" -H @"$HEADER" \
    -H 'content-type: application/json' -d @- "$API/api/v1/requests")"
expect "$code" 503 "issuance by the revoked issuing CA"
crls
if output="$(verify api)"; then fail "the chain of a revoked issuing CA still verifies"; fi
grep -q "certificate revoked" <<<"$output" || fail "unexpected verify error: $output"
echo "OK  the leaf no longer verifies: the issuing CA is revoked"

pki issuing token revoke "$TOKEN_NAME" >/dev/null
printf '\nhierarchy-test: all checks passed\n'
