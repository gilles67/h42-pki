"""Validity cut to the CA certificate and minimum left on it, on every channel (lot 7c).

The root here lives 30 days: a tls_server certificate (47 days) ends with it. With
issuance.min_validity_hours at its maximum (one year), the same root issues nothing more.
"""

from datetime import datetime
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi import FastAPI
from httpx import AsyncClient

from h42pki.core.cms import MessageType, PkiStatus
from h42pki.keystore import KeyStore
from h42pki.models import AuditLog, Authority, Certificate, CertificateRequest
from h42pki.services.est_accounts import EstAccountService
from h42pki.services.scep_ra import ScepRaManager
from h42pki.services.settings import SettingsService
from tests.acme_client import AcmeClient, b64url, csr_der
from tests.acme_fixtures import validate_all
from tests.conftest import RootFactory
from tests.integration.test_est import PASSWORD, basic, certificates, csr_body, enroll
from tests.integration.test_federation_api import enroll as federation_enroll
from tests.integration.test_scep_pki import challenge, enrolment, new_client, read_reply
from tests.x509_helpers import csr_pem, make_csr, name

SHORT_DAYS = 30


@pytest.fixture
async def short_root(make_root: RootFactory) -> datetime:
    """A root of 30 days; returns the end of its certificate."""
    root = await make_root(validity_days=SHORT_DAYS, path_length=1)
    return (await Certificate.get(authority_id=root.id)).not_after


async def too_late() -> None:
    await SettingsService().set("issuance.min_validity_hours", 8760, actor="cli")


def _ends(pem_or_cert: x509.Certificate) -> datetime:
    return pem_or_cert.not_valid_after_utc


# --- admin API ------------------------------------------------------------------------------


async def test_api_truncated_then_refused(
    client: AsyncClient, short_root: datetime, key_for: Any
) -> None:
    csr = csr_pem(make_csr(key_for_ec(), name(CN="a.test"), sans=["dns:a.test"]))
    body = {"csr_pem": csr, "profile": "tls_server"}

    issued = await client.post("/api/v1/requests", json=body)
    await too_late()
    refused = await client.post("/api/v1/requests", json=body)

    assert issued.status_code == 201 and issued.json()["validity_truncated"] is True
    certificate = await Certificate.get(id=issued.json()["certificate_id"])
    assert certificate.not_after == short_root
    entry = await AuditLog.get(action="certificate.issue", object_id=issued.json()["id"])
    assert entry.details["validity_truncated"] is True
    assert entry.details["not_after"] == short_root.isoformat()
    assert datetime.fromisoformat(entry.details["requested_not_after"]) > short_root
    assert refused.status_code == 503
    assert "less than 8760 hours (issuance.min_validity_hours)" in refused.json()["detail"]


def key_for_ec() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


async def test_truncation_is_logged(
    client: AsyncClient, short_root: datetime, caplog: pytest.LogCaptureFixture
) -> None:
    csr = csr_pem(make_csr(key_for_ec(), name(CN="b.test"), sans=["dns:b.test"]))

    await client.post("/api/v1/requests", json={"csr_pem": csr, "profile": "tls_server"})

    assert f"ends on {short_root.isoformat()}, with the CA certificate" in caplog.text


# --- federation (sub_ca) ----------------------------------------------------------------------


async def test_federation_truncated_then_refused(client: AsyncClient, short_root: datetime) -> None:
    async def invite() -> str:
        response = await client.post("/api/v1/federation/invitations", json={"auto_approve": True})
        token: str = response.json()["token"]
        return token

    child_csr = csr_pem(make_csr(ec.generate_private_key(ec.SECP384R1()), name(CN="Child CA")))
    issued = await federation_enroll(client, await invite(), child_csr, "child")
    await too_late()
    other_csr = csr_pem(make_csr(ec.generate_private_key(ec.SECP384R1()), name(CN="Late CA")))
    refused = await federation_enroll(client, await invite(), other_csr, "late")

    assert issued.status_code == 201 and issued.json()["validity_truncated"] is True
    certificate = x509.load_pem_x509_certificate(issued.json()["certificate_pem"].encode())
    assert _ends(certificate) == short_root
    child = await Authority.get(name="child").prefetch_related("certificate")
    assert child.certificate.not_after == short_root
    assert refused.status_code == 503


# --- EST ----------------------------------------------------------------------------------------


async def test_est_truncated_then_refused(
    client: AsyncClient, short_root: datetime, key_for: Any
) -> None:
    await SettingsService().set("est.enabled", True, actor="cli")
    await EstAccountService().create("alice", password=PASSWORD, actor="cli")

    issued = await enroll(client, csr_body(key_for, "c.example.test"), **basic())
    await too_late()
    refused = await enroll(client, csr_body(key_for, "d.example.test"), **basic())

    [certificate] = certificates(issued)
    assert _ends(certificate) == short_root
    assert refused.status_code == 503 and "issuance.min_validity_hours" in refused.text


# --- SCEP ---------------------------------------------------------------------------------------


async def test_scep_truncated_then_refused(
    client: AsyncClient, short_root: datetime, keystore: KeyStore
) -> None:
    await SettingsService().set("scep.enabled", True, actor="cli")
    record = (await ScepRaManager(keystore).ensure()).certificate
    assert record is not None
    ra = x509.load_der_x509_certificate(record.der)
    assert _ends(ra) == short_root  # the RA itself (365 days) ends with the root

    async def send(key: rsa.RSAPrivateKey) -> Any:
        scep = new_client(key, ra)
        response = await client.post(
            "/scep/tls_client",
            params={"operation": "PKIOperation"},
            content=scep.message(MessageType.PKCS_REQ, enrolment(key, await challenge())),
            headers={"Content-Type": "application/x-pki-message"},
        )
        assert response.status_code == 200, response.text
        return read_reply(response.content, scep)

    issued = await send(rsa.generate_private_key(65537, 2048))
    await too_late()
    refused = await send(rsa.generate_private_key(65537, 2048))

    assert issued.status is PkiStatus.SUCCESS and _ends(issued.certificates[0]) == short_root
    assert refused.status is PkiStatus.FAILURE


# --- ACME ---------------------------------------------------------------------------------------


async def test_acme_truncated_then_refused(
    client: AsyncClient, app: FastAPI, short_root: datetime, checker: Any
) -> None:
    await SettingsService().set("acme.enabled", True, actor="cli")
    acme = AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))
    assert (await acme.register()).status_code == 201

    async def finalize(host: str) -> Any:
        created = await acme.post(
            acme.directory["newOrder"], {"identifiers": [{"type": "dns", "value": host}]}
        )
        await validate_all(acme, app, created.json())
        csr = csr_der(ec.generate_private_key(ec.SECP256R1()), [host])
        return await acme.post(created.json()["finalize"], {"csr": b64url(csr)})

    issued = await finalize("e.example.test")
    pem = await acme.get(issued.json()["certificate"])
    await too_late()
    refused = await finalize("f.example.test")

    [leaf] = x509.load_pem_x509_certificates(pem.content)
    assert _ends(leaf) == short_root
    request = await CertificateRequest.filter(channel="acme").order_by("created_at").first()
    assert request is not None and request.metadata["validity_truncated"] is True
    assert refused.status_code == 503
    assert refused.json()["type"] == "urn:ietf:params:acme:error:serverInternal"
