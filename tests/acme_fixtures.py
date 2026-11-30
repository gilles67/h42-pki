"""ACME fixtures and helpers of the integration tests (a pytest plugin of tests/conftest.py)."""

from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI
from httpx import AsyncClient

from h42pki.core.acme.errors import AcmeError
from h42pki.services.acme import validation as validation_module
from h42pki.services.settings import SettingsService
from tests.acme_client import AcmeClient, b64url, csr_der

RootFactory = Callable[..., Awaitable[Any]]  # tests.conftest.RootFactory

BASE = "https://localhost:8443"
PROBLEM = "urn:ietf:params:acme:error:"


class FakeChecker:
    """Stands for the network: records the http-01 checks, fails while ``failures`` > 0."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.dns_calls: list[tuple[str, str, list[str]]] = []
        self.failures = 0

    async def http01(self, host: str, token: str, expected: str) -> None:
        self.calls.append((host, token, expected))
        if self.failures:
            self.failures -= 1
            raise AcmeError("connection", f"cannot reach {host}")

    async def dns01(self, domain: str, expected: str, resolvers: Any) -> None:
        self.dns_calls.append((domain, expected, list(resolvers)))
        if self.failures:
            self.failures -= 1
            raise AcmeError("dns", f"no TXT record _acme-challenge.{domain}")


@pytest.fixture
def checker(app: FastAPI, monkeypatch: pytest.MonkeyPatch) -> FakeChecker:
    fake = FakeChecker()
    app.state.acme_validation.checker = fake
    monkeypatch.setattr(validation_module, "RETRY_DELAYS_SECONDS", (0.0, 0.0))
    return fake


@pytest.fixture
async def acme(make_root: RootFactory, checker: FakeChecker) -> None:
    await make_root()
    await SettingsService().set("acme.enabled", True, actor="cli")


@pytest.fixture
def account_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
async def acme_client(acme: None, client: AsyncClient, account_key: Any) -> AcmeClient:
    acme_client = AcmeClient(client, account_key)
    response = await acme_client.register(contact=["mailto:admin@example.test"])
    assert response.status_code == 201, response.text
    return acme_client


def http01(authz: dict[str, Any]) -> dict[str, Any]:
    [challenge] = [c for c in authz["challenges"] if c["type"] == "http-01"]
    return challenge


def problem(response: Any) -> str:
    assert response.headers["content-type"] == "application/problem+json", response.text
    assert "Replay-Nonce" in response.headers
    return str(response.json()["type"]).removeprefix(PROBLEM)


async def validate_all(
    acme_client: AcmeClient, app: FastAPI, order: dict[str, Any], kind: str = "http-01"
) -> None:
    for authz_url in order["authorizations"]:
        authz = (await acme_client.get(authz_url)).json()
        offered = {c["type"]: c for c in authz["challenges"]}
        challenge = offered.get(kind) or offered["dns-01"]  # a wildcard: dns-01 only
        response = await acme_client.post(challenge["url"], {})
        assert response.status_code == 200, response.text
        if response.json()["status"] == "processing":
            assert response.headers["Retry-After"] == "2"
        assert f'<{authz_url}>;rel="up"' in response.headers["link"]
    await app.state.acme_validation.drain()


async def issue(
    acme_client: AcmeClient, app: FastAPI, *names: str, ips: tuple[str, ...] = ()
) -> tuple[str, dict[str, Any], ec.EllipticCurvePrivateKey]:
    identifiers = [{"type": "dns", "value": n} for n in names]
    identifiers += [{"type": "ip", "value": ip} for ip in ips]
    created = await acme_client.post(
        acme_client.directory["newOrder"], {"identifiers": identifiers}
    )
    assert created.status_code == 201, created.text
    order_url = created.headers["Location"]
    await validate_all(acme_client, app, created.json())
    key = ec.generate_private_key(ec.SECP256R1())
    finalize = created.json()["finalize"]
    csr = csr_der(key, list(names), ips=list(ips))
    response = await acme_client.post(finalize, {"csr": b64url(csr)})
    assert response.status_code == 200, response.text
    return order_url, response.json(), key


# --- availability -----------------------------------------------------------------------------


@pytest.fixture
async def revocable(client: AsyncClient, make_root: RootFactory, checker: FakeChecker) -> None:
    await make_root(crl=True, ocsp=True, public_base_url="http://ca.test")
    await SettingsService().set("acme.enabled", True, actor="cli")


async def registered(client: AsyncClient) -> AcmeClient:
    acme_client = AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))
    assert (await acme_client.register()).status_code == 201
    return acme_client
