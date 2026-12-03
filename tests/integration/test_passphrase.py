"""Passphrase change (ADR-0023): every encrypted field, one transaction, CLI."""

from pathlib import Path

import pytest
from click.testing import Result
from httpx import AsyncClient
from pydantic import SecretStr
from tortoise import Tortoise, fields
from typer.testing import CliRunner

from h42pki.cli import app
from h42pki.config import ENV_PREFIX, get_settings
from h42pki.core.errors import InvalidPassphrase
from h42pki.core.keys import KeyAlgorithm
from h42pki.errors import InvalidRequest, WrongPassphrase
from h42pki.keystore import KeyStore, SoftwareKeyStore
from h42pki.models import AuditLog, Channel, KeyPurpose, PrivateKey
from h42pki.server.lock import ServerLock, lock_path
from h42pki.services.acme.eab import EabService
from h42pki.services.encrypted_fields import (
    ENCRYPTED_FIELDS,
    NOT_ENCRYPTED,
    EncryptedField,
    Protection,
)
from h42pki.services.issuance import IssuanceService
from h42pki.services.passphrase import change_passphrase, check_new_passphrase
from tests.cli_helpers import plain
from tests.conftest import TEST_PASSPHRASE, RootFactory
from tests.x509_helpers import csr_pem, make_csr

NEW = "a brand new passphrase for the keys"
SECRET_WORDS = ("secret", "encrypted", "sealed", "hash", "password", "token")


async def test_every_protected_field_is_classified(client: AsyncClient) -> None:
    """A new binary or secret-looking field must be in ENCRYPTED_FIELDS or NOT_ENCRYPTED."""
    encrypted = {(f.model.__name__, f.field) for f in ENCRYPTED_FIELDS}
    unclassified = []
    for name, model in Tortoise.apps["models"].items():
        for field_name, field in model._meta.fields_map.items():
            binary = isinstance(field, fields.BinaryField)
            if not binary and not any(word in field_name for word in SECRET_WORDS):
                continue
            if (name, field_name) not in encrypted and (name, field_name) not in NOT_ENCRYPTED:
                unclassified.append(f"{name}.{field_name}")

    assert unclassified == []


async def _populate(keystore: KeyStore, make_root: RootFactory) -> None:
    """One value of each kind the passphrase protects."""
    await make_root()
    issuance = IssuanceService(keystore)
    await issuance.issue_service_certificate(["pki.home42.test"], validity_days=10)  # tls key
    for purpose in (KeyPurpose.SCEP_RA, KeyPurpose.SERVERKEYGEN):
        stored = await keystore.generate(KeyAlgorithm.EC_P256)
        await PrivateKey.create(
            algorithm=KeyAlgorithm.EC_P256,
            purpose=purpose,
            encrypted_key=stored.encrypted_key,
            public_key_der=stored.public_key_der,
        )
    await EabService(keystore).create(actor="test")
    key = await keystore.generate(KeyAlgorithm.EC_P256)
    request_key = await SoftwareKeyStore(SecretStr(TEST_PASSPHRASE)).load(key.encrypted_key)
    await issuance.submit(
        csr=csr_pem(make_csr(request_key, sans=["dns:device.home42.test"])),
        profile_name="tls_server",
        validity_days=None,
        actor="scep",
        channel=Channel.SCEP,
        sealed_csr=True,
        force_manual=True,
    )


async def _opens(field: EncryptedField, value: bytes, keystore: SoftwareKeyStore) -> bool:
    try:
        if field.protection is Protection.PKCS8:
            await keystore.load(value)
        else:
            await keystore.open(value)
    except InvalidPassphrase:
        return False
    return True


async def _all_open_with(keystore: SoftwareKeyStore) -> dict[str, bool]:
    result = {}
    for field in ENCRYPTED_FIELDS:
        values = [value for _, value in await field.rows()]
        assert values, field.category
        result[field.category] = all([await _opens(field, v, keystore) for v in values])
    return result


@pytest.fixture
def stores() -> tuple[SoftwareKeyStore, SoftwareKeyStore]:
    return SoftwareKeyStore(SecretStr(TEST_PASSPHRASE)), SoftwareKeyStore(SecretStr(NEW))


async def test_everything_is_reencrypted(
    keystore: KeyStore,
    make_root: RootFactory,
    stores: tuple[SoftwareKeyStore, SoftwareKeyStore],
) -> None:
    old, new = stores
    await _populate(keystore, make_root)
    purposes = set(await PrivateKey.all().values_list("purpose", flat=True))

    changed = await change_passphrase(old, new, actor="cli")

    assert purposes == set(KeyPurpose)  # ca, tls, scep_ra, serverkeygen
    assert changed.counts == {"private_keys": 4, "eab_keys": 1, "scep_csrs": 1}
    assert await _all_open_with(new) == dict.fromkeys(changed.counts, True)
    assert await _all_open_with(old) == dict.fromkeys(changed.counts, False)
    entry = await AuditLog.get(action="keystore.passphrase_change")
    assert entry.details == {"reencrypted": changed.counts}
    assert TEST_PASSPHRASE not in str(entry.details) and NEW not in str(entry.details)


async def test_a_failure_in_the_middle_changes_nothing(
    keystore: KeyStore,
    make_root: RootFactory,
    stores: tuple[SoftwareKeyStore, SoftwareKeyStore],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old, new = stores
    await _populate(keystore, make_root)

    async def broken(self: SoftwareKeyStore, sealed: bytes, target: SoftwareKeyStore) -> bytes:
        raise RuntimeError("disk full")  # after every private key was re-encrypted

    monkeypatch.setattr(SoftwareKeyStore, "reseal", broken)
    with pytest.raises(RuntimeError, match="disk full"):
        await change_passphrase(old, new, actor="cli")

    assert set((await _all_open_with(old)).values()) == {True}
    assert set((await _all_open_with(new)).values()) == {False}
    assert not await AuditLog.filter(action="keystore.passphrase_change").exists()


async def test_wrong_current_passphrase_changes_nothing(
    keystore: KeyStore, make_root: RootFactory, stores: tuple[SoftwareKeyStore, SoftwareKeyStore]
) -> None:
    old, new = stores
    await _populate(keystore, make_root)

    with pytest.raises(WrongPassphrase):
        await change_passphrase(SoftwareKeyStore(SecretStr("not this one")), new, actor="cli")

    assert set((await _all_open_with(old)).values()) == {True}


@pytest.mark.parametrize(
    ("new", "message"),
    [
        ("", "empty"),
        (" padded ", "white space"),
        (TEST_PASSPHRASE, "the current one"),
    ],
)
def test_new_passphrase_rules(new: str, message: str) -> None:
    with pytest.raises(InvalidRequest, match=message) as refused:
        check_new_passphrase(TEST_PASSPHRASE, new)

    assert new.strip() == "" or new.strip() not in refused.value.detail


# --- CLI -------------------------------------------------------------------------------------


runner = CliRunner()


@pytest.fixture
def database(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    path = tmp_path / "data" / "h42pki.sqlite3"
    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{path.as_posix()}")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", TEST_PASSPHRASE)
    get_settings.cache_clear()
    init = invoke("authority", "init", "--name", "home42-root", "--common-name", "Root CA")
    assert init.exit_code == 0, plain(init)
    return path


def invoke(*args: str, stdin: str | None = None) -> Result:
    result = runner.invoke(app, list(args), input=stdin)
    assert "Traceback" not in plain(result)
    return result


def _use(monkeypatch: pytest.MonkeyPatch, passphrase: str) -> None:
    monkeypatch.setenv(f"{ENV_PREFIX}CA_PASSPHRASE", passphrase)
    get_settings.cache_clear()


def test_cli_change_with_a_file(
    database: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "new-passphrase.txt"
    secret.write_text(f"{NEW}\n", encoding="utf-8")  # trailing newline, as an editor writes it

    changed = invoke("passphrase", "change", "--new-passphrase-file", str(secret))
    (previous,) = (database.parent / "backups").iterdir()
    again_with_old = invoke("passphrase", "change", "--new-passphrase-file", str(secret))
    _use(monkeypatch, NEW)
    with_new = invoke("backup")
    old_backup_with_new = invoke("backup", "verify", str(previous))

    assert changed.exit_code == 0, plain(changed)
    assert "re-encrypted: private_keys 1, eab_keys 0, scep_csrs 0" in plain(changed)
    assert "podman secret create h42_pki_ca_passphrase" in plain(changed)
    assert "still open with the OLD passphrase" in plain(changed)
    assert previous.name.startswith("pre-passphrase-") and str(previous) in plain(changed)
    assert NEW not in plain(changed) and TEST_PASSPHRASE not in plain(changed)
    assert again_with_old.exit_code == 1
    assert "does not open the CA key of this database" in plain(again_with_old)
    assert with_new.exit_code == 0
    assert old_backup_with_new.exit_code == 1  # the earlier backup: old passphrase only


def test_cli_change_asks_twice(database: Path) -> None:
    changed = invoke("passphrase", "change", stdin=f"{NEW}\n{NEW}\n")

    assert changed.exit_code == 0, plain(changed)
    assert NEW not in plain(changed)


def test_cli_change_refused_while_the_server_runs(database: Path, tmp_path: Path) -> None:
    secret = tmp_path / "new-passphrase.txt"
    secret.write_text(NEW, encoding="utf-8")
    lock = ServerLock(lock_path(database))
    assert lock.acquire()
    try:
        refused = invoke("passphrase", "change", "--new-passphrase-file", str(secret))
    finally:
        lock.release()

    assert refused.exit_code == 1 and "the server is running" in plain(refused)
    assert not (database.parent / "backups").exists()


def test_cli_change_refuses_the_same_passphrase(database: Path, tmp_path: Path) -> None:
    secret = tmp_path / "same.txt"
    secret.write_text(TEST_PASSPHRASE, encoding="utf-8")

    refused = invoke("passphrase", "change", "--new-passphrase-file", str(secret))

    assert refused.exit_code == 1 and "the current one" in plain(refused)
