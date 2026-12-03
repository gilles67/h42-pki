"""Address of the client of a request, as the rate limiter counts it (ADR-0021).

The TCP peer (Uvicorn runs without proxy headers, ADR-0012), or, when the peer belongs to
``H42_PKI_TRUSTED_PROXIES``, the first untrusted hop of ``X-Forwarded-For`` read from the right.
The same trust test decides whether a ``Client-Cert`` header is read (``api/client_cert.py``).
"""

from collections.abc import Sequence

from starlette.requests import HTTPConnection

from h42pki.core.client_ip import IPAddress, client_ip, is_trusted, limit_key, parse_address
from h42pki.core.hostnames import IPNetwork

FORWARDED_FOR = "x-forwarded-for"


def _proxies(connection: HTTPConnection) -> Sequence[IPNetwork]:
    settings = getattr(connection.app.state, "settings", None)
    return list(getattr(settings, "trusted_proxies", None) or [])


def peer_is_trusted(connection: HTTPConnection, proxies: Sequence[IPNetwork]) -> bool:
    """True when the TCP peer is a trusted reverse proxy."""
    if not proxies or connection.client is None:
        return False
    return is_trusted(parse_address(connection.client.host), proxies)


def request_ip(connection: HTTPConnection) -> IPAddress | None:
    peer = connection.client.host if connection.client is not None else None
    return client_ip(peer, connection.headers.getlist(FORWARDED_FOR), _proxies(connection))


def request_ip_key(connection: HTTPConnection) -> str:
    """The rate-limit key of the client: its address, or its /64 for IPv6."""
    return limit_key(request_ip(connection))
