"""Where ACME validations may connect (ADR-0021).

Everything is allowed by default: the targets of a lab are usually private addresses. Always
refused, whatever the settings: loopback, unspecified, link-local, multicast and broadcast
addresses, and the addresses of the server itself (its own container). The settings
``acme.validation_allowed_networks`` (empty = everything) and ``acme.validation_denied_networks``
narrow it down. An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
"""

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum

from h42pki.core.client_ip import IPAddress
from h42pki.core.hostnames import IPNetwork

_ALWAYS_DENIED: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",  # "this network", 0.0.0.0 unspecified
        "169.254.0.0/16",  # link-local (cloud metadata services among others)
        "224.0.0.0/4",  # multicast
        "255.255.255.255/32",  # broadcast
        "::/128",  # unspecified
        "fe80::/10",  # link-local
        "ff00::/8",  # multicast
    )
)
_LOOPBACK: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)


class Refusal(StrEnum):
    """Why an address is refused (never shown with the address itself to an ACME client)."""

    LOOPBACK = "loopback"
    RESERVED = "reserved"  # unspecified, link-local, multicast, broadcast
    OWN_ADDRESS = "own address"
    NOT_ALLOWED = "not in acme.validation_allowed_networks"
    DENIED = "in acme.validation_denied_networks"


def normalize(address: IPAddress) -> IPAddress:
    """An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) becomes the IPv4 address."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _within(address: IPAddress, networks: Iterable[IPNetwork]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


@dataclass(frozen=True)
class ValidationPolicy:
    """The networks a validation may reach; ``allow_loopback`` is for tests only."""

    allowed: tuple[IPNetwork, ...] = ()
    denied: tuple[IPNetwork, ...] = ()
    own_addresses: frozenset[IPAddress] = field(default_factory=frozenset)
    allow_loopback: bool = False

    def refusal(self, address: IPAddress) -> Refusal | None:
        """None when ``address`` may be reached, else why not."""
        address = normalize(address)
        if _within(address, _LOOPBACK):
            if not self.allow_loopback:
                return Refusal.LOOPBACK
        elif _within(address, _ALWAYS_DENIED):
            return Refusal.RESERVED
        elif address in self.own_addresses:
            return Refusal.OWN_ADDRESS
        if self.allowed and not _within(address, self.allowed):
            return Refusal.NOT_ALLOWED
        if _within(address, self.denied):
            return Refusal.DENIED
        return None

    def allows(self, address: IPAddress) -> bool:
        return self.refusal(address) is None
