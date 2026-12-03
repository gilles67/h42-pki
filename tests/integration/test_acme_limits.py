"""ACME rate limits: rateLimited on newAccount and newOrder, pending authorizations, failed
validations, concurrent validations (B60, ADR-0021)."""

import asyncio
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from httpx import AsyncClient

from h42pki.models import AuditLog
from h42pki.services.acme.validation import AcmeValidation
from h42pki.services.settings import SettingsService
from tests.acme_client import AcmeClient
from tests.acme_fixtures import FakeChecker, http01, problem


def _assert_rate_limited(response: Any) -> None:
    assert response.status_code == 429, response.text
    assert problem(response) == "rateLimited"
    assert int(response.headers["Retry-After"]) >= 1


@pytest.mark.usefixtures("acme")
async def test_new_account_limited_per_address(client: AsyncClient) -> None:
    await SettingsService().set("acme.new_accounts_per_hour", 2, actor="cli")
    clients = [AcmeClient(client, ec.generate_private_key(ec.SECP256R1())) for _ in range(3)]

    first, second = [await c.register() for c in clients[:2]]
    third = await clients[2].register()

    assert (first.status_code, second.status_code) == (201, 201)
    _assert_rate_limited(third)
    # Finding an existing account again is not a creation: it does not count.
    assert (await clients[0].register()).status_code == 200
    [audit] = await AuditLog.filter(action="ratelimit.exceeded")
    assert audit.details["category"] == "acme.new_account"


async def test_new_order_limited_per_account(acme_client: AcmeClient, client: AsyncClient) -> None:
    await SettingsService().set("acme.new_orders_per_hour", 2, actor="cli")

    statuses = [(await acme_client.order(f"www{i}.example.test")).status_code for i in range(2)]
    refused = await acme_client.order("www3.example.test")

    assert statuses == [201, 201]
    _assert_rate_limited(refused)
    # Another account has its own budget.
    other = AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))
    assert (await other.register()).status_code == 201
    assert (await other.order("www3.example.test")).status_code == 201


async def test_pending_authorizations_are_bounded(acme_client: AcmeClient) -> None:
    await SettingsService().set("acme.max_pending_authorizations", 3, actor="cli")

    assert (await acme_client.order("a.example.test", "b.example.test")).status_code == 201
    refused = await acme_client.order("c.example.test", "d.example.test")

    _assert_rate_limited(refused)
    assert "2 pending authorizations" in refused.json()["detail"]
    assert (await acme_client.order("c.example.test")).status_code == 201


async def test_failed_validations_stop_new_orders(
    acme_client: AcmeClient, app: FastAPI, checker: FakeChecker
) -> None:
    await SettingsService().set("acme.failed_validations_per_hour", 1, actor="cli")
    checker.failures = 3  # every attempt of the first challenge fails
    created = await acme_client.order("fail.example.test")
    authz = (await acme_client.get(created.json()["authorizations"][0])).json()
    await acme_client.post(http01(authz)["url"], {})
    await app.state.acme_validation.drain()
    assert (await acme_client.get(created.json()["authorizations"][0])).json()["status"] == (
        "invalid"
    )

    refused = await acme_client.order("next.example.test")

    _assert_rate_limited(refused)
    assert "failed validations" in refused.json()["detail"]


class SlowChecker(FakeChecker):
    """Holds every http-01 check until released, to count the checks running at once."""

    def __init__(self) -> None:
        super().__init__()
        self.running = 0
        self.peak = 0
        self.release = asyncio.Event()

    async def http01(self, host: str, token: str, expected: str) -> None:
        self.running += 1
        self.peak = max(self.peak, self.running)
        try:
            await self.release.wait()
        finally:
            self.running -= 1


async def test_concurrent_validations_are_bounded(acme_client: AcmeClient, app: FastAPI) -> None:
    await SettingsService().set("acme.max_concurrent_validations", 2, actor="cli")
    slow = SlowChecker()
    validation: AcmeValidation = app.state.acme_validation
    validation.checker = slow
    names = [f"n{i}.example.test" for i in range(5)]
    created = await acme_client.order(*names)
    for authz_url in created.json()["authorizations"]:
        authz = (await acme_client.get(authz_url)).json()
        await acme_client.post(http01(authz)["url"], {})

    for _ in range(50):
        await asyncio.sleep(0.01)
    assert slow.running == 2 and validation.active == 2

    slow.release.set()
    await validation.drain()
    assert slow.peak == 2
    order = (await acme_client.get(created.headers["Location"])).json()
    assert order["status"] == "ready"
