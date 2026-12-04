# Example deployment

Three containers of the same image form a hierarchy: `root` → `intermediate` → `issuing`.
There is no reverse proxy: each container serves HTTP and HTTPS by itself, and its CA issues the
certificate of its own HTTPS server.

> [!WARNING]
> Example only. The passphrases in `secrets/EXAMPLE-*.txt` are public. Ports are published on `127.0.0.1`.
> The admin API needs a token ([ADR-0022](../docs/adr/0022-authentification-api-admin.md)): create one inside a
> container, for example `podman-compose -f deploy/compose.yaml exec issuing h42pki token create --name me
> --role operator`; it is printed once.

## Run it

Needs **Podman** (rootless is fine) with **podman-compose ≥ 1.3**, `curl` and `openssl`. Podman is the reference
container engine of the project ([ADR-0016](../docs/adr/0016-podman-moteur-de-reference.md)); Docker with Compose
v2 works too.

```bash
deploy/bootstrap.sh                          # add --fresh to delete a previous run, volumes included
CONTAINER_ENGINE=docker deploy/bootstrap.sh  # same with Docker and Docker Compose v2
```

The script:

1. starts the three containers and creates the root CA (`--path-length 2`);
2. for each child, creates a single-use invitation on the parent and enrols the child with it;
3. issues a `tls_server` certificate with the issuing CA;
4. runs `openssl verify -CAfile root.pem -untrusted chain.pem leaf.pem`.

Volumes of a run made before phase 7b hold a database created without migrations: the containers refuse it
(`created before migrations`), run `bootstrap.sh --fresh` ([ADR-0023](../docs/adr/0023-migrations-et-cycle-de-vie-des-donnees.md)).
Each container backs up its database once a day in `/data/backups` (operations: [`docs/runbook.md`](../docs/runbook.md)).

Every CA is created with `--crl --ocsp` and a public base URL `http://<service>.pki.test:8080`
([ADR-0017](../docs/adr/0017-revocation.md)); `compose.yaml` gives each container that name as a network alias, so
that a child reaches the OCSP of its parent.

## EST

```bash
deploy/est-test.sh                 # after bootstrap.sh, on the issuing CA
ESTCLIENT=/path/to/estclient deploy/est-test.sh   # also with estclient (github.com/globalsign/est)
```

EST is disabled by default (ADR-0018): the script checks that every EST route answers 404, runs
`h42pki config set est.enabled true`, creates an account (the generated password stays in memory, curl reads it on
standard input), then `cacerts`, `simpleenroll` (Basic, then a manual approval with a retry), `simplereenroll` with
the client certificate obtained, `serverkeygen` (the key received matches the certificate, delivered once, stored
copy deleted) and `csrattrs`, and checks that the container logs hold no password nor private key.

`estclient` v1.0.6 builds in a container (its PKCS#11 dependency needs cgo):

```bash
podman run --rm -e CGO_ENABLED=1 -e GOBIN=/out -v "$PWD":/out:Z docker.io/library/golang:1.23 \
  go install github.com/globalsign/est/cmd/estclient@v1.0.6
```

## SCEP

```bash
deploy/scep-test.sh                # after bootstrap.sh, on the issuing CA
```

SCEP is disabled by default ([ADR-0019](../docs/adr/0019-scep.md)): the script checks that the SCEP routes answer 404,
runs `h42pki config set scep.enabled true`, waits for the RA certificate, then runs `sscep` in a container on the
network of the hierarchy, over plain HTTP: `getcaps`, `getca`, `enroll` with a single-use challenge (then the same
challenge refused), a reusable challenge twice, the manual `ocsp_signer` profile (PENDING, `h42pki request approve`,
SUCCESS by polling), renewal signed by the certificate obtained, `getcert` and `getcrl`; it checks that the container
logs hold no challenge nor private key. Challenges only go into private openssl configuration files, never on a
command line.

sscep is no longer packaged by Debian: the script builds `localhost/h42-sscep:0.10.0` from
[`sscep/Containerfile`](sscep/Containerfile) (a pinned release of github.com/certnanny/sscep) when the image is
missing; `SSCEP_IMAGE=…` selects another one. With sscep, `-c` must be the RA certificate (sscep verifies the answer
with it): `sscep enroll -c ra.crt -e ra.crt …`.

## ACME

```bash
deploy/acme-test.sh                # after bootstrap.sh, on the issuing CA
```

ACME is disabled by default ([ADR-0020](../docs/adr/0020-acme.md)): the script checks that `/acme/directory`
answers 404, runs `h42pki config set acme.enabled true`, then runs the clients in containers on the network of the
hierarchy, trusting the root (`LEGO_CA_CERTIFICATES`, `REQUESTS_CA_BUNDLE`):

- lego 5.8.1, http-01 on port 80 under the network alias `www.pki.test`;
- certbot 5.10.0 `--standalone` (`certbot.pki.test`);
- lego dns-01 with a wildcard (`*.wild.pki.test` and `wild.pki.test`) through `pebble-challtestsrv` 2.8.0, fed by
  the `exec` provider of lego, its address in `acme.dns_resolvers`;
- lego with the IP address of its container (http-01, RFC 8738);
- `acme.manual_approval`: lego waits while the order is `processing`, `h42pki request approve` releases it;
- `lego certificates revoke`, then `openssl ocsp` answers `revoked`;
- renewal information (ARI, RFC 9773): `lego run` leaves a valid certificate alone and renews the revoked one at
  once, with `replaces` recorded by the server;
- keyChange: `lego accounts keyrollover`, then the account works with its new key;
- `acme.require_eab`: lego stops without EAB, then lego (`--eab --eab.kid --eab.hmac`) and certbot (`--eab-kid
  --eab-hmac-key`) open accounts with keys of `h42pki acme eab create` (a single-use key is refused twice);
- the outbound validation policy ([ADR-0021](../docs/adr/0021-limitation-de-debit-et-limites-des-entrees.md)):
  the IP address of the lego container put in `acme.validation_denied_networks` makes the challenge `invalid` at
  the first attempt (`rejectedIdentifier`);
- a rate limit: with `acme.new_orders_per_hour` set to 1, the second order of a new account gets `rateLimited`
  (lego honours `Retry-After` and would wait about an hour: the script stops it once the refusal is seen);
- no private key, HMAC key, challenge token or unused nonce in the logs of the container, no HMAC key in the
  audit.

Admin API tokens: `bootstrap.sh`, `est-test.sh` and `revocation-test.sh` each create their own token with the
smallest role they need (`operator`), pass it to `curl -H @file` (never on a command line), check that a request
without it gets `401`, check that it is in neither the logs nor the audit, then revoke it. `smoke-test.sh` does the
same with a `read` token. The other scripts use the CLI only. No script uses the ACME lab mode, which makes no
outbound request anyway: the validation policy needs no adjustment there.

Images: `LEGO_IMAGE`, `CERTBOT_IMAGE`, `CHALLTESTSRV_IMAGE` select others.

Run `est-test.sh`, `scep-test.sh` and `acme-test.sh` before `revocation-test.sh`, which revokes the issuing CA.

## Revocation

```bash
deploy/revocation-test.sh          # after bootstrap.sh, same output directory (deploy/out by default)
```

It issues two certificates from the issuing CA, revokes one, and checks with `openssl`: the CRL (`openssl crl
-text`, `openssl verify -crl_check` and `-crl_check_all`), OCSP (`openssl ocsp`, good then revoked, with and without
`-no_nonce`). Then the intermediate revokes the issuing CA: `h42pki authority check-parent` on the issuing CA sees
it, issuance is refused (503), the chain fails with every CRL, and the issuing CA still answers OCSP. The hierarchy
ends with a revoked issuing CA: run `deploy/bootstrap.sh --fresh` before using it again.

Results are in `deploy/out/` (ignored by git). `podman-compose -f deploy/compose.yaml down
--volumes` removes everything, CA keys included.

**Ports** (B63): `bootstrap.sh` picks free ports on `127.0.0.1` at its first run and writes them, with the compose
project name, to `deploy/out/env`; the other scenarios read that file, and a later `bootstrap.sh` without
`--fresh` keeps them. To choose them, set `ROOT_HTTP_PORT`, `ROOT_HTTPS_PORT`, `INTERMEDIATE_HTTP_PORT`,
`INTERMEDIATE_HTTPS_PORT`, `ISSUING_HTTP_PORT` and `ISSUING_HTTPS_PORT` before `bootstrap.sh --fresh`.

```bash
. deploy/out/env && echo "issuing: https://127.0.0.1:$ISSUING_HTTPS_PORT"
```

A manual `podman-compose -f deploy/compose.yaml up` uses the defaults of `compose.yaml`: 18081-18083 (HTTP) and
18441-18443 (HTTPS).

**Read-only containers** (ADR-0024): every container runs with a read-only root file system and a tmpfs `/tmp`
(`read_only: true`, `tmpfs: [/tmp]` in `compose.yaml`; `--read-only --tmpfs /tmp` with `podman run`). Only `/data` is
written.

## Enrol a child by hand

With manual approval (the default). Run the commands from `deploy/`, where `compose.yaml` is; `CHILD` stands for the
service of a container that has no CA yet:

```bash
# On the parent: the token is on standard output, shown this one time.
podman-compose exec root h42pki federation invite --label lab --path-length 0

# On the child: paste the token on standard input (it stays out of the shell history).
podman-compose exec CHILD h42pki authority init --name lab --common-name "Lab CA" \
  --parent-url https://root:8443 --parent-fingerprint <sha256> --token -

# On the parent, meanwhile:
podman-compose exec root h42pki request list --status pending
podman-compose exec root h42pki request approve <id>
```

If the child stopped waiting: `h42pki authority init --resume --token -`. To give up:
`h42pki authority abandon`.

The host of `--parent-url` must be in `H42_PKI_SERVER_HOSTNAME` or `H42_PKI_SERVER_ALT_NAMES` of
the parent.

## With Podman

- Build the image in the **Docker format**: `podman build --format docker`, or `BUILDAH_FORMAT=docker` for
  podman-compose (the scripts set it). In the default OCI format, Podman drops the `HEALTHCHECK` and containers never
  report `healthy`.
- Rootless containers: run `loginctl enable-linger $USER` once, so that containers and their health checks survive
  the end of your session.
- Rootless Podman cannot publish host ports below 1024 by default; the scenarios use free ports above 1024.
- podman-compose has no `up --wait`: `bootstrap.sh` waits for each container with `h42pki healthcheck` (120 s at
  most, `START_TIMEOUT` to change it), and shows its logs on failure.
- podman-compose always keeps standard input open in `exec`: in a script, add `</dev/null` to the commands that must
  not read it.
- Containers reach each other by service name (`https://root:8443`) through the network DNS (netavark and
  aardvark-dns, installed with Podman on Debian).
- Validated on 2026-11-25 with Debian 13, Podman 5.4.2 (rootless) and podman-compose 1.3.0; revocation scenario
  validated on 2026-11-26 with the same versions (network aliases included).

## Other files

- `all-tests.sh` (`make scenarios`): every scenario one after the other in one session, each on its own ports and
  names, as the release workflow runs them (ADR-0024). It does not touch a hierarchy started by `bootstrap.sh`.
- `hierarchy-test.sh`: standalone end-to-end test of three levels on a compose project of its own, removed at the
  end. The intermediate lives 3 days, so the issuing CA and the leaves are cut to its end. It covers federation, a
  leaf by the API and one by ACME (lego), `openssl verify -crl_check_all`, OCSP at each level, then the revocation
  of the issuing CA by the intermediate.

- `smoke-test.sh`: builds the image and checks one container alone (health, HTTPS, idle mode). Podman by default,
  `CONTAINER_ENGINE=docker` for Docker.
- `data-test.sh`: builds the image and runs the data scenario on one container of its own (free ports, its own
  volume, ADR-0023): backup while serving, `restore` refused while the server runs, then restore and
  `passphrase change` in one-off containers, restart with the new passphrase (OCSP `unknown` for a certificate
  issued after the backup), the old passphrase refused (exit 2), no passphrase in logs, audit or backups.
  Operations: [`docs/runbook.md`](../docs/runbook.md).
- `engine.sh`: choice of the engine, and the helpers for admin tokens (`admin_header`, `AUDIT_HAS_SECRET`), sourced
  by the scripts.

