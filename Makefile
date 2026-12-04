# Development and build tasks. Works from Git Bash on Windows (GNU make) and on Linux/macOS.

# Published image (ADR-0024): ghcr.io, amd64 and arm64, tags X.Y.Z, X.Y, X and latest, set by the
# release workflow. Locally, `make image` tags the version of pyproject.toml.
IMAGE ?= ghcr.io/gilles67/h42-pki
# Container engine (ADR-0016): make image ENGINE=docker
ENGINE ?= podman
# The OCI format, default of Podman, drops HEALTHCHECK.
BUILD_OPTIONS := $(if $(filter podman,$(notdir $(ENGINE))),--format docker)
GIT_REV := $(shell git rev-parse HEAD 2>/dev/null)
VERSION ?= $(shell sed -n 's/^version = "\(.*\)"/\1/p' pyproject.toml)
CREATED := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
# OCI labels (org.opencontainers.image.version, revision, created).
LABEL_ARGS := --build-arg VERSION=$(VERSION) --build-arg REVISION=$(GIT_REV) \
	--build-arg CREATED=$(CREATED)
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: install fmt lint typecheck test check run image image-multiarch audit scan scenarios

install:
	uv sync --all-groups

fmt:
	uv run ruff check --fix .
	uv run ruff format .

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy src

test:
	uv run pytest

check: lint typecheck test

run:
	uv run h42pki serve --reload

image:
	$(ENGINE) build $(BUILD_OPTIONS) $(LABEL_ARGS) -t $(IMAGE):$(VERSION) .

# Both architectures in one manifest (podman, with QEMU registered for the other one). Nothing is
# pushed: publication is the job of the release workflow (docs/release.md).
image-multiarch:
	podman manifest rm $(IMAGE):$(VERSION) 2>/dev/null || true
	podman build $(BUILD_OPTIONS) $(LABEL_ARGS) --platform $(PLATFORMS) \
		--manifest $(IMAGE):$(VERSION) .

# pip-audit of the locked runtime dependencies (.pip-audit-ignore for justified exceptions).
audit:
	scripts/pip-audit.sh

# Trivy on the local image: CRITICAL and HIGH with a fix fail (.trivyignore for exceptions).
scan:
	CONTAINER_ENGINE=$(ENGINE) scripts/trivy-scan.sh $(IMAGE):$(VERSION)

# Every scenario of deploy/, read-only containers, one after the other (docs/release.md).
scenarios:
	CONTAINER_ENGINE=$(ENGINE) deploy/all-tests.sh
