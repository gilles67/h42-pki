#!/usr/bin/env bash
# Trivy scan of a local image (ADR-0024): fails on CRITICAL and HIGH vulnerabilities that have a
# fix, except those listed in .trivyignore (each line justified by a comment above it).
#
# Usage: scripts/trivy-scan.sh IMAGE
# Trivy runs in a container (pinned by digest) on an archive of the image: no socket is shared.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE="${CONTAINER_ENGINE:-podman}"
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36}"
IMAGE="${1:?usage: scripts/trivy-scan.sh IMAGE}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A docker-archive: what Trivy reads as a tar file (not an oci-archive).
"$ENGINE" save --format docker-archive -o "$WORK/image.tar" "$IMAGE"
cp "$ROOT/.trivyignore" "$WORK/.trivyignore"
chmod -R a+rX "$WORK"
"$ENGINE" run --rm -v "$WORK:/work:ro,Z" -v h42pki-trivy-cache:/root/.cache "$TRIVY_IMAGE" \
  image --input /work/image.tar --scanners vuln --severity CRITICAL,HIGH --ignore-unfixed \
  --ignorefile /work/.trivyignore --exit-code 1 --no-progress
