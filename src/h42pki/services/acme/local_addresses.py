"""Addresses of this server (its container), never reached by an ACME validation (ADR-0021).

Read on Linux from ``/proc/net/fib_trie`` (``/32 host LOCAL`` entries: every local IPv4 address)
and ``/proc/net/if_inet6``; elsewhere, or on failure, from the addresses of the host name. Kept
for five minutes. Checked by a spike in a Podman container (10.89.x address, ``::1``, link-local).
"""

import ipaddress
import logging
import socket
import time
from pathlib import Path

from h42pki.core.client_ip import IPAddress, parse_address

log = logging.getLogger(__name__)

CACHE_SECONDS = 300.0
FIB_TRIE = Path("/proc/net/fib_trie")
IF_INET6 = Path("/proc/net/if_inet6")

_cache: tuple[float, frozenset[IPAddress]] | None = None


def _from_fib_trie(text: str) -> set[IPAddress]:
    found: set[IPAddress] = set()
    lines = text.splitlines()
    for previous, line in zip(lines, lines[1:], strict=False):
        if "/32 host LOCAL" in line:
            address = parse_address(previous.split()[-1])
            if address is not None:
                found.add(address)
    return found


def _from_if_inet6(text: str) -> set[IPAddress]:
    found: set[IPAddress] = set()
    for line in text.splitlines():
        fields = line.split()
        if fields:
            try:
                found.add(ipaddress.IPv6Address(int(fields[0], 16)))
            except ValueError:
                continue
    return found


def _from_host_name() -> set[IPAddress]:
    found: set[IPAddress] = set()
    try:
        infos = socket.getaddrinfo(socket.gethostname(), None)
    except OSError:
        return found
    for info in infos:
        address = parse_address(str(info[4][0]).split("%")[0])
        if address is not None:
            found.add(address)
    return found


def read_local_addresses() -> frozenset[IPAddress]:
    """Every address of this host or container (uncached)."""
    found: set[IPAddress] = set()
    try:
        found |= _from_fib_trie(FIB_TRIE.read_text())
    except OSError:
        pass
    try:
        found |= _from_if_inet6(IF_INET6.read_text())
    except OSError:
        pass
    found |= _from_host_name()
    return frozenset(found)


def local_addresses() -> frozenset[IPAddress]:
    """The addresses of this server, cached for five minutes."""
    global _cache
    now = time.monotonic()
    if _cache is None or now - _cache[0] > CACHE_SECONDS:
        addresses = read_local_addresses()
        log.debug("local addresses refused to ACME validations: %d", len(addresses))
        _cache = (now, addresses)
    return _cache[1]
