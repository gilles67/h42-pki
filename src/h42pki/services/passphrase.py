"""The CA passphrase: checked at start-up, changed server stopped (ADR-0023).

``h42pki serve`` with a wrong passphrase used to start, report itself healthy and fail at the
first signature (B66). It now opens one key before anything starts: the key of the local CA, or
any software key of a database that has no CA yet.
"""

from dataclasses import dataclass

from tortoise.transactions import in_transaction

from h42pki.core.errors import InvalidPassphrase
from h42pki.errors import InvalidRequest, WrongPassphrase
from h42pki.keystore import KeyStore, SoftwareKeyStore
from h42pki.models import AuditLog, KeyBackend, KeyPurpose, PrivateKey
from h42pki.services.authority import AuthorityService
from h42pki.services.encrypted_fields import ENCRYPTED_FIELDS, EncryptedField, Protection

NOT_OPENED = (
    "the passphrase does not open the CA key of this database: check the secret "
    "h42_pki_ca_passphrase (or H42_PKI_CA_PASSPHRASE); after `h42pki passphrase change`, the new "
    "one is needed"
)


async def _probe_key() -> PrivateKey | None:
    authority = await AuthorityService().find_local()
    if authority is not None and authority.private_key is not None:
        return authority.private_key
    software = PrivateKey.filter(backend=KeyBackend.SOFTWARE)
    return await software.filter(purpose=KeyPurpose.CA).first() or await software.first()


async def check_passphrase(keystore: KeyStore) -> None:
    """Raise WrongPassphrase if the passphrase does not open a stored key (none: nothing to do)."""
    key = await _probe_key()
    if key is None:
        return
    try:
        await keystore.load(key.encrypted_key)
    except InvalidPassphrase:
        raise WrongPassphrase(NOT_OPENED) from None


# --- passphrase change ------------------------------------------------------------------------


@dataclass(frozen=True)
class PassphraseChanged:
    counts: dict[str, int]  # re-encrypted values by category of ENCRYPTED_FIELDS


def check_new_passphrase(old: str, new: str) -> None:
    """Rules of a new passphrase (the value itself never appears in a message)."""
    if not new:
        raise InvalidRequest("the new passphrase is empty")
    if new != new.strip():
        # Secret files are read stripped (config.py): it would not be the same passphrase.
        raise InvalidRequest("the new passphrase starts or ends with white space")
    if new == old:
        raise InvalidRequest("the new passphrase is the current one")


async def _rewrap(
    field: EncryptedField, value: bytes, old: SoftwareKeyStore, new: SoftwareKeyStore
) -> bytes:
    if field.protection is Protection.PKCS8:
        return await old.rewrap(value, new)
    return await old.reseal(value, new)


async def _opens(field: EncryptedField, value: bytes, keystore: SoftwareKeyStore) -> bool:
    try:
        if field.protection is Protection.PKCS8:
            await keystore.load(value)
        else:
            await keystore.open(value)
    except InvalidPassphrase:
        return False
    return True


async def change_passphrase(
    old: SoftwareKeyStore, new: SoftwareKeyStore, *, actor: str
) -> PassphraseChanged:
    """Re-encrypt every field of ENCRYPTED_FIELDS in one transaction (server stopped).

    Everything is read again and opened with the new passphrase before the commit; any failure
    rolls the whole change back. Audited without any secret, counts only.
    """
    await check_passphrase(old)
    counts: dict[str, int] = {}
    async with in_transaction():
        for field in ENCRYPTED_FIELDS:
            rows = await field.rows()
            for row_id, value in rows:
                try:
                    rewrapped = await _rewrap(field, value, old, new)
                except InvalidPassphrase:
                    raise WrongPassphrase(
                        f"a value of {field.category} ({row_id}) does not open with the current "
                        "passphrase: nothing was changed"
                    ) from None
                await field.model.filter(id=row_id).update(**{field.field: rewrapped})
            counts[field.category] = len(rows)
        for field in ENCRYPTED_FIELDS:  # checked before the commit
            for row_id, value in await field.rows():
                if not await _opens(field, value, new):
                    raise WrongPassphrase(
                        f"a value of {field.category} ({row_id}) does not open with the new "
                        "passphrase: nothing was changed"
                    )
        await AuditLog.record(
            actor=actor,
            action="keystore.passphrase_change",
            object_type="keystore",
            object_id="software",
            details={"reencrypted": counts},
        )
    return PassphraseChanged(counts)
