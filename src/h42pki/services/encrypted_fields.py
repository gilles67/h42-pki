"""Everything the passphrase protects in the database, in one list (ADR-0023).

`h42pki passphrase change` re-encrypts exactly these fields. A test walks every binary field and
every field named like a secret in the models: each must be listed here or in ``NOT_ENCRYPTED``,
so a new encrypted field cannot be forgotten by the passphrase change.
"""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import UUID

from tortoise.models import Model

from h42pki.models import (
    CertificateRequest,
    Channel,
    EnrollmentCredential,
    KeyBackend,
    PrivateKey,
)


class Protection(StrEnum):
    PKCS8 = "pkcs8"  # encrypted PKCS#8 DER (KeyStore.load)
    SEALED = "sealed"  # AES-256-GCM under a scrypt key (KeyStore.seal / open)


@dataclass(frozen=True)
class EncryptedField:
    category: str  # name in the audit and the messages
    model: type[Model]
    field: str
    protection: Protection
    # (id, value) of the rows that hold a value protected by the passphrase.
    rows: Callable[[], Awaitable[list[tuple[UUID, bytes]]]]


async def _private_keys() -> list[tuple[UUID, bytes]]:
    # Every purpose: CA, HTTPS server (tls), SCEP RA, EST server-generated keys (serverkeygen).
    rows = await PrivateKey.filter(backend=KeyBackend.SOFTWARE).values_list("id", "encrypted_key")
    return [(row[0], bytes(row[1])) for row in rows]


async def _eab_keys() -> list[tuple[UUID, bytes]]:
    rows = await EnrollmentCredential.filter(sealed_secret__isnull=False).values_list(
        "id", "sealed_secret"
    )
    return [(row[0], bytes(row[1])) for row in rows]


async def _sealed_csrs() -> list[tuple[UUID, bytes]]:
    # SCEP requests: the CSR holds the challenge password (ADR-0019), marked in the metadata.
    rows = await CertificateRequest.filter(channel=Channel.SCEP).values_list(
        "id", "csr_der", "metadata"
    )
    return [(row[0], bytes(row[1])) for row in rows if _sealed(row[2])]


def _sealed(metadata: Any) -> bool:
    return isinstance(metadata, dict) and bool(metadata.get("csr_sealed"))


ENCRYPTED_FIELDS: tuple[EncryptedField, ...] = (
    EncryptedField("private_keys", PrivateKey, "encrypted_key", Protection.PKCS8, _private_keys),
    EncryptedField("eab_keys", EnrollmentCredential, "sealed_secret", Protection.SEALED, _eab_keys),
    EncryptedField("scep_csrs", CertificateRequest, "csr_der", Protection.SEALED, _sealed_csrs),
)

# Binary or secret-looking fields that the passphrase does not protect, and why.
NOT_ENCRYPTED: dict[tuple[str, str], str] = {
    ("Certificate", "der"): "public certificate",
    ("Certificate", "public_key_der"): "public key",
    ("PrivateKey", "public_key_der"): "public key",
    ("Crl", "der"): "public CRL",
    ("Authority", "pending_csr_der"): "CSR of a subordinate CA (public key and name)",
    ("CertificateRequest", "csr_der"): "plain CSR, except SCEP ones (listed as scep_csrs)",
    ("EnrollmentCredential", "secret_hash"): "hash (scrypt or SHA-256): no passphrase",
    ("FederationInvitation", "secret_hash"): "SHA-256 hash: no passphrase",
    ("AdminToken", "token_hash"): "SHA-256 hash: no passphrase",
    ("ScepTransaction", "signer_cert_der"): "certificate of the SCEP client (public)",
    ("AcmeChallenge", "token"): "ACME challenge token: public, served by the client (RFC 8555)",
}
