"""Address of the client of a request, for rate limits (ADR-0021).

The TCP peer, unless it belongs to ``H42_PKI_TRUSTED_PROXIES``: then ``X-Forwarded-For`` is read
from the right, trusted hops are skipped, and the first untrusted address is the client. A
client that is not a trusted proxy cannot choose its address with the header: it is ignored.
"""

import ipaddress
from collections.abc import Iterable, Sequence

from h42pki.core.hostnames import IPNetwork

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# IPv6 clients are counted per /64: a host usually owns a whole /64 and can rotate within it.
IPV6_LIMIT_PREFIX = 64


def parse_address(value: str) -> IPAddress | None:
    """An IP address, tolerating ``[v6]`` brackets; IPv4-mapped IPv6 becomes IPv4."""
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_trusted(address: IPAddress | None, proxies: Sequence[IPNetwork]) -> bool:
    return address is not None and any(address in network for network in proxies)


def client_ip(
    peer: str | None, forwarded_for: Iterable[str], trusted: Sequence[IPNetwork]
) -> IPAddress | None:
    """The client address; ``forwarded_for`` holds every ``X-Forwarded-For`` header value."""
    peer_address = parse_address(peer) if peer is not None else None
    if not is_trusted(peer_address, trusted):
        return peer_address
    hops = [item for value in forwarded_for for item in value.split(",") if item.strip()]
    candidate = peer_address
    for item in reversed(hops):
        address = parse_address(item)
        if address is None:
            # A garbled list: keep the last hop known for sure.
            return candidate
        candidate = address
        if not is_trusted(address, trusted):
            return address
    return candidate


def limit_key(address: IPAddress | None) -> str:
    """Key of an address in the rate limiter: the address, or its /64 for IPv6."""
    if address is None:
        return "unknown"
    if isinstance(address, ipaddress.IPv6Address):
        return str(ipaddress.IPv6Network((address, IPV6_LIMIT_PREFIX), strict=False))
    return str(address)
