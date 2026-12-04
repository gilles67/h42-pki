"""ARI (RFC 9773): certID and suggested window."""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from h42pki.core.acme.ari import cert_id, parse_cert_id, serial_octets, suggested_window
from h42pki.core.acme.errors import AcmeError

# RFC 9773 section 4.1: keyIdentifier 69:88:5B:6B:..., serial number 00:87:65:43:21.
RFC_KEY_IDENTIFIER = bytes.fromhex("69885B6B87464041E1B37B847BA0AE2CDE01C8D4")
RFC_SERIAL = 0x87654321
RFC_CERT_ID = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"


def test_rfc9773_vector() -> None:
    assert parse_cert_id(RFC_CERT_ID) == (RFC_KEY_IDENTIFIER, RFC_SERIAL)
    assert serial_octets(RFC_SERIAL) == bytes.fromhex("0087654321")


def test_round_trip() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ari")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.AuthorityKeyIdentifier(RFC_KEY_IDENTIFIER, None, None), critical=False)
        .sign(key, hashes.SHA256())
    )

    assert parse_cert_id(cert_id(certificate)) == (RFC_KEY_IDENTIFIER, certificate.serial_number)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "abc",
        "a.b.c",
        ".AIdlQyE",
        "aYhba4dGQEHhs3uEe6CuLN4ByNQ.",
        "aYhba4dGQEHhs3uEe6CuLN4ByNQ.hwA",  # negative (high bit set)
        "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AAE",  # not minimal (leading zero)
        "aYhba4dGQEHhs3uEe6CuLN4ByNQ=.AIdlQyE",
    ],
)
def test_unreadable(text: str) -> None:
    with pytest.raises(AcmeError) as raised:
        parse_cert_id(text)

    assert raised.value.code == "malformed"


def test_window_of_47_days() -> None:
    start_of_life = datetime(2026, 12, 1, tzinfo=UTC)

    start, end = suggested_window(
        start_of_life, start_of_life + timedelta(days=47), revoked=False, now=start_of_life
    )

    assert (start - start_of_life).days == 31 and (end - start_of_life).days == 39
    assert start < end


def test_window_of_a_revoked_certificate() -> None:
    now = datetime(2026, 12, 2, tzinfo=UTC)

    start, end = suggested_window(now, now + timedelta(days=47), revoked=True, now=now)

    assert start < end < now


def test_window_of_a_truncated_certificate(key_for: object) -> None:
    """The window follows the real lifetime: a certificate cut to the CA end (lot 7c) gets its
    renewal window within that shorter life, not within the 47 days the profile asked for."""
    from h42pki.core.keys import KeyAlgorithm
    from h42pki.core.profiles import BUILTIN_PROFILES
    from tests.unit.core.test_issued import NOW, _issue, _root

    issuer_key = key_for(KeyAlgorithm.EC_P256)  # type: ignore[operator]
    short_root = _root(issuer_key, validity_days=12)
    issued = _issue(
        (short_root, issuer_key),
        "tls_server",
        key_for(KeyAlgorithm.EC_P256),
        sans=["dns:a"],  # type: ignore[operator]
    )
    leaf = issued.certificate

    start, end = suggested_window(
        leaf.not_valid_before_utc, leaf.not_valid_after_utc, revoked=False, now=NOW
    )

    assert issued.validity_truncated
    assert BUILTIN_PROFILES["tls_server"].validity_days == 47
    lifetime = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert lifetime == timedelta(days=12)
    assert start == leaf.not_valid_before_utc + lifetime * 2 / 3
    assert end == leaf.not_valid_before_utc + lifetime * 5 / 6 < leaf.not_valid_after_utc
