# Container engine of the deploy scripts (sourced, ADR-0016): Podman by default, Docker with
# CONTAINER_ENGINE=docker. Script variable only: it is not a setting of h42-pki.
# shellcheck shell=bash

CONTAINER_ENGINE="${CONTAINER_ENGINE:-podman}"

need() { # need COMMAND HINT
  command -v "$1" >/dev/null 2>&1 || {
    printf 'error: %s not found: %s\n' "$1" "$2" >&2
    exit 2
  }
}

need_engine() {
  case "$CONTAINER_ENGINE" in
    podman)
      need podman "install Podman, or set CONTAINER_ENGINE=docker"
      # The OCI format, default of Podman, drops HEALTHCHECK. For podman-compose --build:
      export BUILDAH_FORMAT=docker
      BUILD_OPTIONS=(--format docker)
      ;;
    docker)
      need docker "install Docker, or unset CONTAINER_ENGINE to use Podman"
      BUILD_OPTIONS=()
      ;;
    *)
      printf 'error: CONTAINER_ENGINE must be podman or docker, not %s\n' "$CONTAINER_ENGINE" >&2
      exit 2
      ;;
  esac
}

need_compose() {
  need_engine
  if [ "$CONTAINER_ENGINE" = podman ]; then
    need podman-compose "install podman-compose 1.3 or later, or set CONTAINER_ENGINE=docker"
    COMPOSE=(podman-compose)
  else
    docker compose version >/dev/null 2>&1 || {
      echo "error: 'docker compose' not found: install Docker Compose v2" >&2
      exit 2
    }
    COMPOSE=(docker compose)
  fi
}

# --- admin API tokens (ADR-0022) ---------------------------------------------------------------
# A script creates its own token by the CLI, with the smallest role it needs, keeps it in a
# private header file for `curl -H @FILE` (never on a command line), checks that it reached
# neither the logs nor the audit, and revokes it.

admin_header() { # admin_header FILE TOKEN: "Authorization: Bearer TOKEN" in a file only we read
  (umask 077 && printf 'Authorization: Bearer %s\n' "$2" >"$1")
}

# Python run in a container: exit 1 when the secret read on standard input is in the audit.
# shellcheck disable=SC2034 # used by the scripts that source this file
AUDIT_HAS_SECRET='
import sqlite3, sys
from h42pki.config import get_settings
secret = sys.stdin.read().strip()
path = get_settings().database_url.removeprefix("sqlite://")
pattern = f"%{secret}%"
found = sqlite3.connect(path).execute(
    "SELECT count(*) FROM audit_log WHERE details LIKE ? OR actor LIKE ? OR object_id LIKE ?",
    (pattern, pattern, pattern),
).fetchone()[0]
sys.exit(1 if found or not secret else 0)
'

# --- ports (B63) ---------------------------------------------------------------------------------
# Every scenario publishes free ports chosen at launch, so that all of them can run one after the
# other (and in CI) next to anything else listening on the machine.

free_port() { # a TCP port free on 127.0.0.1 right now
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

HIERARCHY_PORTS=(ROOT_HTTP_PORT ROOT_HTTPS_PORT INTERMEDIATE_HTTP_PORT INTERMEDIATE_HTTPS_PORT
  ISSUING_HTTP_PORT ISSUING_HTTPS_PORT)

load_hierarchy() { # load_hierarchy OUT: ports and compose project written there by bootstrap.sh
  if [ -f "$1/env" ]; then
    # shellcheck disable=SC1091 # written by bootstrap.sh
    . "$1/env"
  fi
}
