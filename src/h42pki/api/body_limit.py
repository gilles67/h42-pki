"""Request size limit, before the body is read (ADR-0021).

``server.max_request_bytes`` (``hot``) bounds every request body:

- a ``Content-Length`` beyond the limit is refused at once with ``413``, without reading the
  body (the connection is then closed by the server);
- a body without ``Content-Length`` (chunked) is counted as it arrives: at the first byte beyond
  the limit, the application gets no more, and the client gets ``413`` if no answer has begun.

The limit is read from the settings snapshot of the launcher (reloaded every few seconds), never
from the database on each request; without a launcher (tests), the snapshot on ``app.state``.
"""

from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from h42pki.api.problems import problem
from h42pki.core.settings_schema import RuntimeSettings

_DEFAULTS = RuntimeSettings()


def runtime_settings(app: Any) -> RuntimeSettings:
    """The settings snapshot kept by the launcher, or the defaults."""
    state = getattr(app, "state", None)
    watcher = getattr(state, "settings_watcher", None)
    current = getattr(watcher, "current", None)
    return current if isinstance(current, RuntimeSettings) else _DEFAULTS


def _content_length(scope: Scope) -> int | None:
    for name, value in scope.get("headers") or ():
        if name == b"content-length":
            try:
                return int(value)
            except ValueError:
                return None  # h11 refuses it anyway
    return None


def _refusal(limit: int) -> Any:
    return problem(
        413,
        "Content Too Large",
        f"the request body is larger than {limit} bytes (server.max_request_bytes)",
        headers={"Connection": "close"},
    )


class BodyLimitMiddleware:
    """Pure ASGI middleware: refuse request bodies larger than ``server.max_request_bytes``."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = runtime_settings(scope.get("app")).server.max_request_bytes
        length = _content_length(scope)
        if length is not None and length > limit:
            await _refusal(limit)(scope, receive, send)
            return

        received = 0
        exceeded = False
        started = False
        refused = False

        async def refuse() -> None:
            nonlocal refused
            if not refused:
                refused = True
                await _refusal(limit)(scope, receive, send)

        async def limited_receive() -> Message:
            # Beyond the limit the application sees a disconnection, and its own answer (a 400
            # from a body parser, for instance) is replaced by the 413 below.
            nonlocal received, exceeded
            if exceeded:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal started
            if exceeded and not started:
                await refuse()
                return
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not exceeded or started:
                raise
        if exceeded and not started:
            await refuse()
