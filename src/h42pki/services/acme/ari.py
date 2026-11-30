"""Renewal information (ARI, RFC 9773): the certificate of a certID and its suggested window.

Every certificate issued by a local CA has a window (not only those obtained by ACME): the route
only reads.
"""

from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509

from h42pki.core.acme.ari import parse_cert_id, suggested_window
from h42pki.core.acme.errors import AcmeError
from h42pki.models import Authority, AuthorityKind, Certificate, CertificateStatus


@dataclass(frozen=True)
class RenewalInfo:
    start: datetime
    end: datetime


async def certificate_of(cert_id: str) -> Certificate | None:
    """The certificate a certID names, if a local CA issued it (AKI = SKI of that CA)."""
    key_identifier, serial = parse_cert_id(cert_id)
    for authority in await Authority.filter(kind=AuthorityKind.LOCAL).prefetch_related(
        "certificate"
    ):
        if authority.certificate is None:
            continue
        issuer = x509.load_der_x509_certificate(authority.certificate.der)
        try:
            ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        except x509.ExtensionNotFound:
            continue
        if ski.digest == key_identifier:
            return await Certificate.get_or_none(
                issuer_id=authority.id, serial_hex=format(serial, "x")
            )
    return None


async def renewal_info(cert_id: str) -> RenewalInfo:
    record = await certificate_of(cert_id)
    if record is None:
        raise AcmeError("malformed", "no certificate of this CA has this certID", status=404)
    start, end = suggested_window(
        record.not_before,
        record.not_after,
        revoked=record.status is CertificateStatus.REVOKED,
        now=datetime.now(UTC),
    )
    return RenewalInfo(start, end)
