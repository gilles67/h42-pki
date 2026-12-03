"""Request size limit on a real Uvicorn listener: refused before the body is sent (ADR-0021)."""

import asyncio
import socket
from collections.abc import Callable
from typing import Any

from h42pki.config import Settings
from h42pki.services.settings import SettingsService
from tests.integration.server.conftest import wait_for


def _post_head_only(port: int, path: str, length: int) -> tuple[int, bytes]:
    """Send only the head of a large POST; read the answer and whether the server closes."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        raw.sendall(
            f"POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\n"
            "Content-Type: application/ocsp-request\r\n\r\n".encode("ascii")
        )
        data = b""
        while True:
            chunk = raw.recv(4096)
            if not chunk:  # the server closed the connection without waiting for the body
                break
            data += chunk
    status = int(data.split(b" ", 2)[1])
    return status, data


async def test_large_content_length_refused_without_the_body(
    run_launcher: Any, server_settings: Callable[..., Settings]
) -> None:
    async with run_launcher(server_settings()) as running:
        port = running.settings.http_port
        status, data = await asyncio.to_thread(_post_head_only, port, "/ocsp", 10 * 1024 * 1024)

        assert status == 413
        assert b"server.max_request_bytes" in data


async def test_the_limit_follows_the_setting(
    run_launcher: Any, server_settings: Callable[..., Settings]
) -> None:
    async with run_launcher(server_settings()) as running:
        watcher = running.launcher._watcher
        assert running.launcher._app.state.settings_watcher is watcher

        await SettingsService().set("server.max_request_bytes", 2048, actor="test")
        await wait_for(lambda: watcher.current.server.max_request_bytes == 2048, "the reload")

        status, _ = await asyncio.to_thread(
            _post_head_only, running.settings.http_port, "/ocsp", 4096
        )
        assert status == 413
