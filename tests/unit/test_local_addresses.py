"""Addresses of the server read from /proc (spike in a Podman container, ADR-0021)."""

import ipaddress

from h42pki.services.acme import local_addresses

FIB_TRIE = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 10.89.0.0/24 2 0 2
        |-- 10.89.0.0
           /24 link UNICAST
        |-- 10.89.0.2
           /32 host LOCAL
        |-- 10.89.0.255
           /32 link BROADCAST
  +-- 127.0.0.0/8 2 0 2
     |-- 127.0.0.1
        /32 host LOCAL
Local:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.89.0.2
        /32 host LOCAL
"""
IF_INET6 = """00000000000000000000000000000001 01 80 10 80       lo
fe80000000000000c068e2fffe369b30 02 40 20 80     eth0
"""


def test_fib_trie() -> None:
    assert local_addresses._from_fib_trie(FIB_TRIE) == {
        ipaddress.ip_address("10.89.0.2"),
        ipaddress.ip_address("127.0.0.1"),
    }


def test_if_inet6() -> None:
    assert local_addresses._from_if_inet6(IF_INET6 + "garbage\n") == {
        ipaddress.ip_address("::1"),
        ipaddress.ip_address("fe80::c068:e2ff:fe36:9b30"),
    }


def test_this_machine_has_addresses() -> None:
    found = local_addresses.read_local_addresses()

    assert ipaddress.ip_address("127.0.0.1") in found
    assert local_addresses.local_addresses() == local_addresses.local_addresses()
