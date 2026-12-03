"""Request size limit (server.max_request_bytes), refused before the body is read (ADR-0021)."""

from collections.abc import AsyncIterator
from types import SimpleNamespace

from fastapi import FastAPI
from httpx import AsyncClient

from h42pki.core.settings_schema import build_settings

DEFAULT_LIMIT = 128 * 1024


async def test_content_length_beyond_the_limit_is_refused(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/requests",
        content=b"x" * (DEFAULT_LIMIT + 1),
        headers={"content-type": "application/json"},
    )

    assert response.status_code == 413
    assert response.headers["content-type"] == "application/problem+json"
    assert "server.max_request_bytes" in response.json()["detail"]
    assert response.headers["connection"] == "close"


async def test_protocol_routes_are_bounded_too(client: AsyncClient) -> None:
    response = await client.post(
        "/ocsp",
        content=b"\x30" * (DEFAULT_LIMIT + 1),
        headers={"content-type": "application/ocsp-request"},
    )

    assert response.status_code == 413


async def test_a_body_within_the_limit_goes_through(client: AsyncClient) -> None:
    response = await client.post("/api/v1/requests", json={"csr_pem": "x", "profile": "nope"})

    assert response.status_code != 413


async def _chunks(total: int, size: int = 16 * 1024) -> AsyncIterator[bytes]:
    sent = 0
    while sent < total:
        chunk = b"x" * min(size, total - sent)
        sent += len(chunk)
        yield chunk


async def test_chunked_body_is_counted_as_it_arrives(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/requests",
        content=_chunks(DEFAULT_LIMIT + 10),
        headers={"content-type": "application/json"},
    )

    assert "content-length" not in response.request.headers
    assert response.status_code == 413


async def test_the_limit_comes_from_the_launcher_snapshot(
    app: FastAPI, client: AsyncClient
) -> None:
    small = build_settings({"server.max_request_bytes": 2048})
    app.state.settings_watcher = SimpleNamespace(current=small)

    refused = await client.post("/ocsp", content=b"\x30" * 4096)
    chunked = await client.post("/api/v1/requests", content=_chunks(4096, 1024))

    assert refused.status_code == chunked.status_code == 413
    assert "2048 bytes" in refused.json()["detail"]
