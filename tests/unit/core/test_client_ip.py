"""core.client_ip: client address behind trusted proxies only (ADR-0021)."""

import ipaddress

import pytest

from h42pki.core.client_ip import client_ip, limit_key, parse_address
from h42pki.core.hostnames import parse_networks

PROXIES = parse_networks(["10.0.0.0/24", "fd00::/64"])


def _ip(text: str) -> object:
    return ipaddress.ip_address(text)


def test_untrusted_peer_ignores_the_header() -> None:
    assert client_ip("203.0.113.9", ["198.51.100.1"], PROXIES) == _ip("203.0.113.9")


def test_no_trusted_proxy_ignores_the_header() -> None:
    assert client_ip("10.0.0.5", ["198.51.100.1"], []) == _ip("10.0.0.5")


def test_trusted_proxy_gives_the_rightmost_untrusted_hop() -> None:
    # A client can write anything on the left: only the hop added by the proxy counts.
    header = ["1.2.3.4, 198.51.100.7, 10.0.0.9"]

    assert client_ip("10.0.0.5", header, PROXIES) == _ip("198.51.100.7")


def test_several_header_lines_are_one_list() -> None:
    assert client_ip("10.0.0.5", ["1.2.3.4", "198.51.100.7"], PROXIES) == _ip("198.51.100.7")


def test_only_trusted_hops_gives_the_leftmost() -> None:
    assert client_ip("10.0.0.5", ["10.0.0.7, 10.0.0.8"], PROXIES) == _ip("10.0.0.7")


def test_trusted_proxy_without_header_is_the_client() -> None:
    assert client_ip("10.0.0.5", [], PROXIES) == _ip("10.0.0.5")


def test_garbled_hop_stops_at_the_last_known() -> None:
    assert client_ip("10.0.0.5", ["198.51.100.7, garbage"], PROXIES) == _ip("10.0.0.5")
    assert client_ip("10.0.0.5", ["garbage, 10.0.0.8"], PROXIES) == _ip("10.0.0.8")


def test_ipv6_hops_and_brackets() -> None:
    assert client_ip("fd00::1", ["[2001:db8::5]"], PROXIES) == _ip("2001:db8::5")


def test_ipv4_mapped_peer_is_ipv4() -> None:
    assert client_ip("::ffff:10.0.0.5", ["198.51.100.7"], PROXIES) == _ip("198.51.100.7")
    assert parse_address("::ffff:192.0.2.1") == _ip("192.0.2.1")


def test_unknown_peer() -> None:
    assert client_ip(None, ["198.51.100.7"], PROXIES) is None
    assert client_ip("testclient", [], PROXIES) is None


@pytest.mark.parametrize(
    ("address", "key"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        (None, "unknown"),
    ],
)
def test_limit_key(address: str | None, key: str) -> None:
    assert limit_key(parse_address(address) if address else None) == key
