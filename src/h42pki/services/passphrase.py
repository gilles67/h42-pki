"""The CA passphrase: checked at start-up (ADR-0023).

``h42pki serve`` with a wrong passphrase used to start, report itself healthy and fail at the
first signature (B66). It now opens one key before anything starts: the key of the local CA, or
any software key of a database that has no CA yet.
"""

from h42pki.core.errors import InvalidPassphrase
from h42pki.errors import WrongPassphrase
from h42pki.keystore import KeyStore
from h42pki.models import KeyBackend, KeyPurpose, PrivateKey
from h42pki.services.authority import AuthorityService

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
