"""Outbound validation policy of http-01 (ADR-0021): refused addresses, redirections, a single
resolution per hop (no DNS rebinding), and a refused challenge is not tried again."""

import asyncio
import socket
from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi import FastAPI

from h42pki.core.acme.errors import AcmeError
from h42pki.core.settings_schema import AcmeSettings
from h42pki.models import AcmeChallenge
from h42pki.services.acme import validation
from h42pki.services.acme.validation import NetworkChecker, PolicyRefused
from h42pki.services.settings import SettingsService
from tests.acme_client import AcmeClient
from tests.acme_fixtures import http01

TOKEN = "tok"  # noqa: S105 - an ACME token
EXPECTED = "tok.thumbprint"
PATH = f"/.well-known/acme-challenge/{TOKEN}"


class Server:
    """HTTP/1.0 server on 127.0.0.1 recording the Host header of each request."""

    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.hosts: list[str] = []
        self.port = 0

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        line = (await reader.readline()).decode()
        while (header := await reader.readline()) not in (b"\r\n", b""):
            name, _, value = header.decode().partition(":")
            if name.lower() == "host":
                self.hosts.append(value.strip())
        path = line.split(" ")[1] if " " in line else "/"
        status, headers, body = self.routes.get(path, (404, {}, b"no"))
        head = f"HTTP/1.0 {status} X\r\nContent-Length: {len(body)}\r\n"
        head += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        writer.write(head.encode() + b"\r\n" + body)
        await writer.drain()
        writer.close()


@pytest.fixture
async def server(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[Server]:
    server = Server()
    listener = await asyncio.start_server(server.handle, "127.0.0.1", 0)
    server.port = listener.sockets[0].getsockname()[1]
    monkeypatch.setattr(validation, "REDIRECT_PORTS", (80, 443, server.port))
    async with listener:
        yield server


def checker(allow_loopback: bool = True, **acme: Any) -> NetworkChecker:
    return NetworkChecker(settings=AcmeSettings(**acme), allow_loopback=allow_loopback)


@pytest.fixture
def resolver(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """Name → addresses for getaddrinfo, with the count of resolutions per name."""
    table: dict[str, list[str]] = {}
    calls: list[str] = []

    async def getaddrinfo(self: Any, host: str, port: int, **_: Any) -> list[tuple[Any, ...]]:
        calls.append(host)
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
            for a in table[host]
        ]

    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", getaddrinfo)
    table["__calls__"] = calls
    return table


async def test_loopback_refused_by_default() -> None:
    with pytest.raises(PolicyRefused) as raised:
        await checker(allow_loopback=False).http01("127.0.0.1", TOKEN, EXPECTED)

    assert raised.value.code == "rejectedIdentifier"


@pytest.mark.parametrize("address", ["169.254.169.254", "[fe80::1]", "0.0.0.0", "[::]"])  # noqa: S104
async def test_reserved_refused(address: str) -> None:
    with pytest.raises(PolicyRefused) as raised:
        await checker().http01(address, TOKEN, EXPECTED)

    assert raised.value.code == "rejectedIdentifier"


async def test_denied_network(server: Server) -> None:
    server.routes[PATH] = (200, {}, EXPECTED.encode())

    with pytest.raises(PolicyRefused) as raised:
        await checker(validation_denied_networks=["127.0.0.0/30"]).http01(
            f"127.0.0.1:{server.port}", TOKEN, EXPECTED
        )

    assert raised.value.code == "rejectedIdentifier"
    assert server.hosts == []  # nothing was sent


async def test_allowed_networks(server: Server) -> None:
    server.routes[PATH] = (200, {}, EXPECTED.encode())

    await checker(validation_allowed_networks=["127.0.0.0/8"]).http01(
        f"127.0.0.1:{server.port}", TOKEN, EXPECTED
    )
    with pytest.raises(PolicyRefused):
        await checker(validation_allowed_networks=["10.0.0.0/8"]).http01(
            f"127.0.0.1:{server.port}", TOKEN, EXPECTED
        )


async def test_name_resolving_to_refused_addresses(resolver: dict[str, list[str]]) -> None:
    resolver["internal.example.test"] = ["127.0.0.1", "169.254.1.1"]

    with pytest.raises(PolicyRefused) as raised:
        await checker(allow_loopback=False).http01("internal.example.test", TOKEN, EXPECTED)

    assert raised.value.code == "connection"
    assert "127.0.0.1" not in raised.value.detail and "169.254" not in raised.value.detail


async def test_unknown_name(resolver: dict[str, list[str]]) -> None:
    with pytest.raises(AcmeError) as raised:
        await checker().http01("nowhere.example.test", TOKEN, EXPECTED)

    assert raised.value.code == "dns" and not isinstance(raised.value, PolicyRefused)


async def test_redirection_to_refused_address(server: Server) -> None:
    server.routes[PATH] = (302, {"Location": "http://169.254.169.254/latest/meta-data/"}, b"")

    with pytest.raises(PolicyRefused) as raised:
        await checker().http01(f"127.0.0.1:{server.port}", TOKEN, EXPECTED)

    assert raised.value.code == "connection"
    assert "169.254" not in raised.value.detail


async def test_redirection_to_denied_name(server: Server, resolver: dict[str, list[str]]) -> None:
    resolver["evil.example.test"] = ["127.0.0.2"]
    server.routes[PATH] = (302, {"Location": f"http://evil.example.test:{server.port}/x"}, b"")

    with pytest.raises(PolicyRefused) as raised:
        await checker(validation_denied_networks=["127.0.0.2/32"]).http01(
            f"127.0.0.1:{server.port}", TOKEN, EXPECTED
        )

    assert raised.value.code == "connection"
    assert len(server.hosts) == 1  # only the first hop reached a server


async def test_connects_to_checked_address_with_host_header(
    server: Server, resolver: dict[str, list[str]]
) -> None:
    resolver["www.example.test"] = ["127.0.0.1"]
    server.routes[PATH] = (301, {"Location": "/moved"}, b"")
    server.routes["/moved"] = (200, {}, EXPECTED.encode())

    await checker().http01(f"www.example.test:{server.port}", TOKEN, EXPECTED)

    assert server.hosts == [f"www.example.test:{server.port}"] * 2
    assert resolver["__calls__"] == ["www.example.test"] * 2  # once per hop, never again


async def test_next_address_when_first_unreachable(
    server: Server, resolver: dict[str, list[str]]
) -> None:
    resolver["www.example.test"] = ["127.0.0.3", "127.0.0.1"]  # nothing listens on .3
    server.routes[PATH] = (200, {}, EXPECTED.encode())

    await checker().http01(f"www.example.test:{server.port}", TOKEN, EXPECTED)

    assert server.hosts == [f"www.example.test:{server.port}"]


async def test_refused_challenge_not_retried(acme_client: AcmeClient, app: FastAPI) -> None:
    """Through the whole flow, with the real checker: one attempt, invalid, no address shown."""
    app.state.acme_validation.checker = NetworkChecker()
    await SettingsService().set("acme.validation_denied_networks", ["192.0.2.0/24"], actor="cli")
    created = await acme_client.order("192.0.2.10", kind="ip")
    authz_url = created.json()["authorizations"][0]
    challenge = http01((await acme_client.get(authz_url)).json())

    await acme_client.post(challenge["url"], {})
    await app.state.acme_validation.drain()

    authz = (await acme_client.get(authz_url)).json()
    assert authz["status"] == "invalid"
    [failed] = [c for c in authz["challenges"] if c["type"] == "http-01"]
    assert failed["error"]["type"].endswith(":rejectedIdentifier")
    assert "not allowed" in failed["error"]["detail"]
    stored = await AcmeChallenge.get(id=failed["url"].rsplit("/", 1)[1])
    assert stored.attempts == 1
