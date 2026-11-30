"""ACME renewal information (ARI, RFC 9773): certificate identifiers and suggested windows.

``certID`` = ``base64url(keyIdentifier of the AuthorityKeyIdentifier)`` ``.``
``base64url(serial number, DER content octets)`` (RFC 9773 section 4.1).

The suggested window runs from 2/3 to 5/6 of the lifetime of the certificate (for 47 days: from
about the 31st to the 39th day); a revoked certificate gets a window in the past, so that the
client renews at once (ADR-0020).
"""

from datetime import datetime, timedelta

from cryptography import x509

from h42pki.core.acme.errors import AcmeError
from h42pki.core.acme.jws import b64url, b64url_decode

REVOKED_WINDOW = (timedelta(hours=2), timedelta(hours=1))  # before now: start, end


def serial_octets(serial: int) -> bytes:
    """Content octets of the DER INTEGER of a (positive) serial number."""
    return serial.to_bytes(serial.bit_length() // 8 + 1, "big")


def cert_id(certificate: x509.Certificate) -> str:
    """The ARI identifier of ``certificate`` (it needs an AuthorityKeyIdentifier)."""
    try:
        aki = certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    except x509.ExtensionNotFound:
        raise ValueError("the certificate has no AuthorityKeyIdentifier") from None
    if aki.key_identifier is None:
        raise ValueError("the AuthorityKeyIdentifier has no keyIdentifier")
    return f"{b64url(aki.key_identifier)}.{b64url(serial_octets(certificate.serial_number))}"


def parse_cert_id(text: str) -> tuple[bytes, int]:
    """(keyIdentifier, serial number) of a ``certID``; ``malformed`` when unreadable."""
    parts = text.split(".")
    if len(parts) != 2 or not all(parts):
        raise AcmeError("malformed", "a certID is two base64url parts separated by a dot")
    key_identifier = b64url_decode(parts[0], "keyIdentifier of the certID")
    octets = b64url_decode(parts[1], "serial number of the certID")
    serial = int.from_bytes(octets, "big", signed=True)
    if serial <= 0 or serial_octets(serial) != octets:
        raise AcmeError(
            "malformed", "the serial number of the certID is not a positive DER integer"
        )
    return key_identifier, serial


def suggested_window(
    not_before: datetime, not_after: datetime, *, revoked: bool, now: datetime
) -> tuple[datetime, datetime]:
    """(start, end) of the renewal window; in the past for a revoked certificate."""
    if revoked:
        return now - REVOKED_WINDOW[0], now - REVOKED_WINDOW[1]
    lifetime = not_after - not_before
    return not_before + lifetime * 2 / 3, not_before + lifetime * 5 / 6
