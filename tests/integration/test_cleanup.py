"""Retention and cleanup (ADR-0023): each rule, what must be kept, expired requests in protocols."""

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from typer.testing import CliRunner

from h42pki.api.federation.schemas import EnrollOut
from h42pki.core.acme.states import order_status_of_request
from h42pki.core.keys import KeyAlgorithm
from h42pki.core.settings_schema import EstSettings
from h42pki.errors import Conflict, Forbidden
from h42pki.keystore import KeyStore
from h42pki.models import (
    AccountStatus,
    AcmeAccount,
    AcmeAuthorization,
    AcmeChallenge,
    AcmeNonce,
    AcmeOrder,
    AuditLog,
    Certificate,
    CertificateRequest,
    ChallengeType,
    CredentialKind,
    CredentialStatus,
    EnrollmentCredential,
    IdentifierType,
    OrderStatus,
    Profile,
    RequestStatus,
    ScepNonce,
    ScepTransaction,
    ScepTransactionStatus,
)
from h42pki.services.cleanup import cleanup
from h42pki.services.est import EstService
from h42pki.services.federation import Enrolment
from h42pki.services.issuance import IssuanceService
from h42pki.services.scep import PkiStatus, ScepService
from h42pki.services.settings import SettingsService
from tests.conftest import IssueFactory, RootFactory
from tests.x509_helpers import csr_pem, make_csr

NOW = datetime.now(UTC)
LATER = NOW + timedelta(days=31)


async def _pending_request(keystore: KeyStore, **options: Any) -> CertificateRequest:
    stored = await keystore.generate(KeyAlgorithm.EC_P256)
    key = await keystore.load(stored.encrypted_key)
    return await IssuanceService(keystore).submit(
        csr=csr_pem(make_csr(key, sans=["dns:device.home42.test"])),
        profile_name="tls_server",
        validity_days=None,
        actor="test",
        force_manual=True,
        **options,
    )


async def test_pending_requests_expire_and_stay_visible(
    client: AsyncClient, keystore: KeyStore, make_root: RootFactory
) -> None:
    await make_root()
    old = await _pending_request(keystore)
    await SettingsService().set("issuance.pending_expiry_days", 40, actor="test")
    kept_for_now = await cleanup(LATER)
    await SettingsService().unset("issuance.pending_expiry_days", actor="test")

    counts = await cleanup(LATER)
    expired = await CertificateRequest.get(id=old.id)
    listed = await client.get("/api/v1/requests", params={"status": "expired"})
    approve = client.post(f"/api/v1/requests/{old.id}/approve")

    assert kept_for_now["requests_expired"] == 0 and counts["requests_expired"] == 1
    assert expired.status is RequestStatus.EXPIRED and expired.decided_by == "system"
    assert expired.rejection_reason == "expired: no decision within 30 days"
    assert expired.decided_at == LATER
    assert [item["id"] for item in listed.json()] == [str(old.id)]
    assert (await approve).status_code == 409
    with pytest.raises(Conflict):
        await IssuanceService(keystore).approve(old.id, actor="test")


async def test_expired_request_in_each_protocol(
    client: AsyncClient, keystore: KeyStore, make_root: RootFactory
) -> None:
    authority = await make_root()
    request = await _pending_request(keystore)
    await cleanup(LATER)
    request = await CertificateRequest.get(id=request.id)
    transaction = await ScepTransaction.create(
        authority=authority,
        transaction_id="t-1",
        message_type=19,
        sender_nonce="00",
        signer_cert_der=b"\x30",
        status=ScepTransactionStatus.PENDING,
        request=request,
    )

    with pytest.raises(Forbidden, match="expired without a decision"):
        await EstService._outcome(request, EstSettings())
    scep = await ScepService._state(transaction)
    federation = EnrollOut.from_enrolment(Enrolment(request, None, []))

    assert scep.status is PkiStatus.FAILURE
    assert order_status_of_request(request.status.value) == "invalid"
    assert (federation.status, federation.reason) == (
        "rejected",
        "expired: no decision within 30 days",
    )


async def _order(account: AcmeAccount, *, expires_at: datetime, **fields: Any) -> AcmeOrder:
    order = await AcmeOrder.create(
        account=account,
        profile=await Profile.get(name="tls_server"),
        expires_at=expires_at,
        identifiers=[{"type": "dns", "value": "a.home42.test"}],
        **fields,
    )
    authorization = await AcmeAuthorization.create(
        order=order,
        identifier_type=IdentifierType.DNS,
        identifier_value="a.home42.test",
        expires_at=expires_at,
    )
    await AcmeChallenge.create(
        authorization=authorization, type=ChallengeType.HTTP_01, token=f"tok-{order.id}"
    )
    return order


async def test_acme_orders_without_certificate_are_deleted(
    client: AsyncClient, make_root: RootFactory, issue: IssueFactory, key_for: Any
) -> None:
    await make_root()
    account = await AcmeAccount.create(jwk={"kty": "EC"}, jwk_thumbprint="t", contact=[])
    issued = await issue("tls_server", _csr(key_for))
    certificate = await Certificate.get(id=issued.certificate_id)
    stale = await _order(account, expires_at=NOW, status=OrderStatus.INVALID)
    abandoned = await _order(account, expires_at=NOW, status=OrderStatus.PENDING)
    recent = await _order(account, expires_at=LATER, status=OrderStatus.INVALID)
    with_certificate = await _order(
        account, expires_at=NOW, status=OrderStatus.VALID, certificate=certificate
    )

    counts = await cleanup(LATER)

    remaining = set(await AcmeOrder.all().values_list("id", flat=True))
    assert counts["acme_orders"] == 2
    assert remaining == {recent.id, with_certificate.id}
    assert not {stale.id, abandoned.id} & remaining
    assert await AcmeAuthorization.all().count() == 2  # cascade
    assert await AcmeChallenge.all().count() == 2
    assert await AcmeAccount.filter(id=account.id).exists()


def _csr(key_for: Any) -> str:
    return csr_pem(make_csr(key_for(KeyAlgorithm.EC_P256), sans=["dns:a.home42.test"]))


async def _credential(kind: CredentialKind, identifier: str, **fields: Any) -> EnrollmentCredential:
    return await EnrollmentCredential.create(
        kind=kind,
        identifier=identifier,
        secret_hash=f"sha256${identifier}",
        created_by="t",
        **fields,
    )


async def test_credentials_retention(client: AsyncClient) -> None:
    scep, eab, est = (
        CredentialKind.SCEP_CHALLENGE,
        CredentialKind.ACME_EAB,
        CredentialKind.EST_BASIC,
    )
    expired = await _credential(scep, "expired", expires_at=NOW - timedelta(days=1))
    used_up = await _credential(eab, "used-up", max_uses=1, use_count=1, last_used_at=NOW)
    disabled = await _credential(scep, "disabled", status=CredentialStatus.DISABLED)
    active = await _credential(scep, "active", max_uses=None)
    reusable = await _credential(eab, "reusable", max_uses=None, use_count=12, last_used_at=NOW)
    recently_expired = await _credential(scep, "recent", expires_at=LATER)
    est_account = await _credential(est, "est-user", status=CredentialStatus.DISABLED)
    account = await AcmeAccount.create(
        jwk={"kty": "EC"}, jwk_thumbprint="t", contact=[], eab_credential=used_up
    )

    before = await cleanup(NOW + timedelta(days=89))
    counts = await cleanup(NOW + timedelta(days=91))

    remaining = set(await EnrollmentCredential.all().values_list("identifier", flat=True))
    assert before["credentials"] == 0 and counts["credentials"] == 3
    assert remaining == {
        active.identifier,
        reusable.identifier,
        recently_expired.identifier,
        est_account.identifier,
    }
    assert {expired.identifier, used_up.identifier, disabled.identifier}.isdisjoint(remaining)
    account = await AcmeAccount.get(id=account.id)
    assert account.eab_credential_id is None and account.status is AccountStatus.VALID


async def test_nonces(client: AsyncClient, make_root: RootFactory) -> None:
    authority = await make_root()
    await AcmeNonce.create(value="old", expires_at=NOW - timedelta(minutes=1))
    await AcmeNonce.create(value="fresh", expires_at=NOW + timedelta(hours=1))
    await ScepNonce.create(authority=authority, nonce="aa", transaction_id="t")

    soon = await cleanup(NOW)
    later = await cleanup(NOW + timedelta(days=31))

    assert (soon["acme_nonces"], soon["scep_nonces"]) == (1, 0)
    assert (later["acme_nonces"], later["scep_nonces"]) == (1, 1)


async def test_audit_retention_and_summary(client: AsyncClient) -> None:
    await AuditLog.record(actor="t", action="old", object_type="t", object_id="1")
    unlimited = await cleanup(NOW + timedelta(days=3650))
    await SettingsService().set("audit.retention_days", 365, actor="test")

    limited = await cleanup(NOW + timedelta(days=366))

    actions = list(await AuditLog.all().values_list("action", flat=True))
    summaries = await AuditLog.filter(action="maintenance.cleanup").order_by("timestamp")
    assert unlimited["audit_entries"] == 0 and limited["audit_entries"] > 0
    assert "old" not in actions and "maintenance.cleanup" in actions
    assert summaries[-1].details == limited and summaries[-1].actor == "system"


def test_maintenance_run_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    from h42pki.cli import app
    from h42pki.config import ENV_PREFIX, get_settings
    from tests.cli_helpers import plain

    monkeypatch.setenv(f"{ENV_PREFIX}DATABASE_URL", f"sqlite://{tmp_path.as_posix()}/h.sqlite3")
    monkeypatch.setenv(f"{ENV_PREFIX}ENVIRONMENT", "test")
    get_settings.cache_clear()

    result = CliRunner().invoke(app, ["maintenance", "run"])

    assert result.exit_code == 0, plain(result)
    for name in ("certificates_expired", "requests_expired", "acme_orders", "audit_entries"):
        assert f"{name}: 0" in plain(result)
