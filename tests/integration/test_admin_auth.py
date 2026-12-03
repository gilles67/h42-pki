"""Admin API authentication and roles (B24, ADR-0022)."""

import logging
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from httpx import AsyncClient

from h42pki.api.admin.auth import ROLE_MARKER
from h42pki.core.admin_tokens import Role, new_token
from h42pki.core.keys import KeyAlgorithm, SupportedPrivateKey
from h42pki.models import (
    AdminToken,
    AuditLog,
    Certificate,
    CredentialKind,
    EnrollmentCredential,
)
from h42pki.services.settings import SettingsService
from tests.conftest import TEST_ACTOR, ClientForRole, RootFactory, bearer
from tests.x509_helpers import csr_pem, make_csr, name

KeyFor = Callable[[KeyAlgorithm], SupportedPrivateKey]

# Authenticated otherwise: by the invitation token (ADR-0015).
EXEMPT = {
    ("POST", "/api/v1/federation/enroll"),
    ("GET", "/api/v1/federation/enroll/{enrollment_id}"),
}
ADMIN_ONLY = {
    ("POST", "/api/v1/private-keys"),
    ("DELETE", "/api/v1/private-keys/{private_key_id}"),
    ("POST", "/api/v1/federation/invitations"),
    ("DELETE", "/api/v1/federation/invitations/{invitation_id}"),
    ("POST", "/api/v1/federation/children/{name}/revoke"),
}


def _roles(dependant: Dependant) -> Iterator[Role]:
    for dependency in dependant.dependencies:
        role = getattr(dependency.call, ROLE_MARKER, None)
        if role is not None:
            yield role
        yield from _roles(dependency)


def _api_routes(app: FastAPI) -> Iterator[tuple[str, str, APIRoute]]:
    for route in app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api/"):
            for method in route.methods:
                yield method, route.path, route


def test_every_admin_route_declares_its_role(app: FastAPI) -> None:
    """The inventory: a new route under /api without a role fails here."""
    seen: set[tuple[str, str]] = set()
    for method, path, route in _api_routes(app):
        seen.add((method, path))
        roles = set(_roles(route.dependant))
        if (method, path) in EXEMPT:
            assert not roles, (method, path)
            continue
        assert len(roles) == 1, f"{method} {path}: no role (or several) declared"
        [role] = roles
        if (method, path) in ADMIN_ONLY:
            expected = Role.ADMIN
        elif method == "GET":
            expected = Role.READ
        else:
            expected = Role.OPERATOR
        assert role is expected, f"{method} {path}: {role}, expected {expected}"
    assert EXEMPT <= seen and ADMIN_ONLY <= seen  # the lists name real routes
    assert ("GET", "/api/v1/config") in seen and ("GET", "/api/v1/rate-limits") in seen


async def test_openapi_declares_the_bearer_scheme(anon_client: AsyncClient) -> None:
    schema = (await anon_client.get("/openapi.json")).json()

    assert schema["components"]["securitySchemes"]["AdminToken"] == {
        "type": "http",
        "scheme": "bearer",
        "description": "Admin token created by `h42pki token create` (ADR-0022).",
    }
    assert schema["paths"]["/api/v1/config"]["get"]["security"] == [{"AdminToken": []}]
    assert "security" not in schema["paths"]["/ca/chain.pem"]["get"]


@pytest.mark.parametrize("path", ["/", "/health", "/favicon.ico", "/docs", "/openapi.json"])
async def test_public_routes_need_no_token(anon_client: AsyncClient, path: str) -> None:
    assert (await anon_client.get(path)).status_code == 200


async def test_refused_tokens_get_the_same_answer(
    anon_client: AsyncClient, client: AsyncClient
) -> None:
    expired = await bearer("expired", Role.ADMIN)
    revoked = await bearer("revoked", Role.ADMIN)
    await AdminToken.filter(name="expired").update(expires_at=datetime.now(UTC))
    await AdminToken.filter(name="revoked").update(revoked_at=datetime.now(UTC))
    attempts: list[dict[str, str]] = [
        {},
        {"Authorization": "Basic YTpi"},
        {"Authorization": "Bearer"},
        {"Authorization": "Bearer garbage"},
        {"Authorization": f"Bearer {new_token()}"},  # well formed, unknown
        {"Authorization": client.headers["Authorization"].replace("Bearer ", "Bearer x")},
        expired,
        revoked,
    ]

    answers = [await anon_client.get("/api/v1/config", headers=h) for h in attempts]

    assert {answer.status_code for answer in answers} == {401}
    assert len({answer.content for answer in answers}) == 1
    for answer in answers:
        assert answer.headers["www-authenticate"] == "Bearer"
        assert answer.headers["content-type"] == "application/problem+json"
    assert (await client.get("/api/v1/config")).status_code == 200


async def test_roles(client_with_role: ClientForRole) -> None:
    reader = await client_with_role(Role.READ)
    operator = await client_with_role(Role.OPERATOR)
    account = {"username": "device", "password": "a long enough password"}

    assert (await reader.get("/api/v1/est/accounts")).status_code == 200
    refused = await reader.post("/api/v1/est/accounts", json=account)
    assert refused.status_code == 403
    assert refused.json()["detail"] == "this operation needs the operator role"
    assert (await operator.post("/api/v1/est/accounts", json=account)).status_code == 201
    created = await operator.post("/api/v1/private-keys", json={"algorithm": "ec_p256"})
    assert created.status_code == 403
    assert created.json()["detail"] == "this operation needs the admin role"
    [audit] = await AuditLog.filter(action="est.account.create")
    assert audit.actor == "token:test-operator-1"


def _sub_ca_csr(key_for: KeyFor) -> str:
    return csr_pem(make_csr(key_for(KeyAlgorithm.EC_P384), name(CN="Issuing CA", O="Home42")))


async def test_ca_certificates_need_the_admin_role(
    client: AsyncClient,
    client_with_role: ClientForRole,
    make_root: RootFactory,
    key_for: KeyFor,
) -> None:
    authority = await make_root()
    operator = await client_with_role(Role.OPERATOR)
    body = {"csr_pem": _sub_ca_csr(key_for), "profile": "sub_ca"}

    refused = await operator.post("/api/v1/requests", json=body)
    pending = (await client.post("/api/v1/requests", json=body)).json()
    approval = await operator.post(f"/api/v1/requests/{pending['id']}/approve")
    root_certificate = await Certificate.get(authority_id=authority.id)
    revocation = await operator.post(
        f"/api/v1/certificates/{root_certificate.id}/revoke", json={"reason": "superseded"}
    )
    rejection = await operator.post(
        f"/api/v1/requests/{pending['id']}/reject", json={"reason": "not now"}
    )

    assert refused.status_code == approval.status_code == revocation.status_code == 403
    assert "admin role" in approval.json()["detail"]
    assert rejection.status_code == 200  # a rejection issues nothing
    issued = await client.post("/api/v1/requests", json={**body, "csr_pem": _sub_ca_csr(key_for)})
    approved = await client.post(f"/api/v1/requests/{issued.json()['id']}/approve")
    assert approved.status_code == 200 and approved.json()["decided_by"] == TEST_ACTOR


async def test_failures_are_limited_per_address(
    anon_client: AsyncClient, client: AsyncClient
) -> None:
    await SettingsService().set("server.auth_failures_per_minute", 3, actor="cli")
    wrong = {"Authorization": f"Bearer {new_token()}"}

    statuses = [
        (await anon_client.get("/api/v1/config", headers=wrong)).status_code for _ in range(5)
    ]
    limited = await anon_client.get("/api/v1/config", headers=wrong)

    assert statuses == [401, 401, 401, 429, 429]
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) >= 1
    # A valid token is not held back by the failures of others behind the same address.
    assert (await client.get("/api/v1/config")).status_code == 200
    [audit] = await AuditLog.filter(action="ratelimit.exceeded")
    assert audit.details["category"] == "admin.auth_failure"
    state = (await client.get("/api/v1/rate-limits")).json()
    [entry] = [e for e in state["entries"] if e["category"] == "admin.auth_failure"]
    assert entry["remaining"] == 0 and entry["retry_after"] >= 1


async def test_rate_limits_lists_locked_credentials(client: AsyncClient) -> None:
    until = datetime.now(UTC) + timedelta(minutes=10)
    await EnrollmentCredential.create(
        kind=CredentialKind.EST_BASIC,
        identifier="locked-device",
        secret_hash="x",  # noqa: S106 - never checked here
        created_by="cli",
        failed_attempts=5,
        locked_until=until,
    )

    state = (await client.get("/api/v1/rate-limits")).json()

    [locked] = state["locked_credentials"]
    assert (locked["kind"], locked["identifier"], locked["failed_attempts"]) == (
        "est_basic",
        "locked-device",
        5,
    )


async def test_last_used_at_at_most_once_a_minute(client: AsyncClient) -> None:
    await client.get("/api/v1/config")
    first = (await AdminToken.get(name="test-admin")).last_used_at
    await client.get("/api/v1/config")
    second = (await AdminToken.get(name="test-admin")).last_used_at
    stale = datetime.now(UTC) - timedelta(minutes=2)
    await AdminToken.filter(name="test-admin").update(last_used_at=stale)
    await client.get("/api/v1/config")
    third = (await AdminToken.get(name="test-admin")).last_used_at

    assert first is not None and first == second
    assert third is not None and third > stale + timedelta(minutes=1)


async def test_no_token_in_logs_or_audit(
    anon_client: AsyncClient, client: AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    token = client.headers["Authorization"].removeprefix("Bearer ")
    unknown = new_token()

    await client.get("/api/v1/config")
    await anon_client.get("/api/v1/config", headers={"Authorization": f"Bearer {unknown}"})

    audits: list[Any] = await AuditLog.all().values_list("details", flat=True)
    for secret in (token, unknown, token[13:]):
        assert secret not in caplog.text
        assert all(secret not in str(details) for details in audits)


async def test_refused_invitations_count_as_failures(
    anon_client: AsyncClient, make_root: RootFactory, key_for: KeyFor
) -> None:
    await make_root()
    await SettingsService().set("server.auth_failures_per_minute", 2, actor="cli")
    body = {"csr_pem": _sub_ca_csr(key_for), "name": "child"}
    headers = {"Authorization": "Bearer h42fed_garbage"}

    statuses = [
        (
            await anon_client.post("/api/v1/federation/enroll", json=body, headers=headers)
        ).status_code
        for _ in range(3)
    ]

    assert statuses == [401, 401, 429]
