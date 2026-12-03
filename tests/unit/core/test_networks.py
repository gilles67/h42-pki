"""core.networks: where ACME validations may connect (ADR-0021)."""

import ipaddress

import pytest

from h42pki.core.hostnames import parse_networks
from h42pki.core.networks import Refusal, ValidationPolicy, normalize

OPEN = ValidationPolicy()


def ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(text)


@pytest.mark.parametrize(
    ("address", "refusal"),
    [
        ("127.0.0.1", Refusal.LOOPBACK),
        ("127.8.9.10", Refusal.LOOPBACK),
        ("::1", Refusal.LOOPBACK),
        ("0.0.0.0", Refusal.RESERVED),  # noqa: S104 - an address, not a bind
        ("::", Refusal.RESERVED),
        ("169.254.169.254", Refusal.RESERVED),
        ("fe80::1", Refusal.RESERVED),
        ("224.0.0.1", Refusal.RESERVED),
        ("ff02::1", Refusal.RESERVED),
        ("255.255.255.255", Refusal.RESERVED),
        ("::ffff:127.0.0.1", Refusal.LOOPBACK),  # IPv4-mapped
        ("::ffff:169.254.1.1", Refusal.RESERVED),
    ],
)
def test_always_refused(address: str, refusal: Refusal) -> None:
    assert OPEN.refusal(ip(address)) is refusal


@pytest.mark.parametrize("address", ["10.89.0.7", "192.168.1.20", "fd00::5", "203.0.113.9"])
def test_everything_else_allowed_by_default(address: str) -> None:
    assert OPEN.allows(ip(address))


def test_own_addresses_refused() -> None:
    policy = ValidationPolicy(own_addresses=frozenset({ip("10.89.0.2"), ip("fd00::2")}))

    assert policy.refusal(ip("10.89.0.2")) is Refusal.OWN_ADDRESS
    assert policy.refusal(ip("::ffff:10.89.0.2")) is Refusal.OWN_ADDRESS
    assert policy.refusal(ip("fd00::2")) is Refusal.OWN_ADDRESS
    assert policy.allows(ip("10.89.0.3"))


def test_allowed_networks_narrow_down() -> None:
    policy = ValidationPolicy(allowed=tuple(parse_networks(["10.0.0.0/8", "fd00::/8"])))

    assert policy.allows(ip("10.89.0.7"))
    assert policy.allows(ip("::ffff:10.1.2.3"))
    assert policy.allows(ip("fd12::1"))
    assert policy.refusal(ip("192.168.1.20")) is Refusal.NOT_ALLOWED
    assert policy.refusal(ip("2001:db8::1")) is Refusal.NOT_ALLOWED


def test_denied_networks() -> None:
    policy = ValidationPolicy(
        allowed=tuple(parse_networks(["10.0.0.0/8"])),
        denied=tuple(parse_networks(["10.89.0.0/24", "2001:db8::/32"])),
    )

    assert policy.refusal(ip("10.89.0.7")) is Refusal.DENIED
    assert policy.allows(ip("10.89.1.7"))
    assert (
        ValidationPolicy(denied=tuple(parse_networks(["2001:db8::/32"]))).refusal(ip("2001:db8::5"))
        is Refusal.DENIED
    )


def test_loopback_for_tests_only() -> None:
    policy = ValidationPolicy(allow_loopback=True, denied=tuple(parse_networks(["127.0.0.2"])))

    assert policy.allows(ip("127.0.0.1"))
    assert policy.refusal(ip("127.0.0.2")) is Refusal.DENIED
    assert policy.refusal(ip("169.254.0.1")) is Refusal.RESERVED


def test_normalize() -> None:
    assert normalize(ip("::ffff:192.0.2.1")) == ip("192.0.2.1")
    assert normalize(ip("2001:db8::1")) == ip("2001:db8::1")
