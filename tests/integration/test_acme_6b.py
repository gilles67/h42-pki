"""ACME lot 6b (ADR-0020): keyChange, external account binding, renewal information (ARI)."""

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from httpx import AsyncClient

from h42pki.core.acme.jws import jwk_of, thumbprint
from h42pki.models import AcmeAccount, AuditLog
from tests.acme_client import AcmeClient
from tests.acme_fixtures import BASE, problem

# --- keyChange --------------------------------------------------------------------------------


async def test_key_change(acme_client: AcmeClient) -> None:
    old_key = acme_client.key
    old_kid = acme_client.kid or ""
    new_key = ed25519.Ed25519PrivateKey.generate()

    changed = await acme_client.key_change(new_key)
    with_new_key = await acme_client.get(old_kid)
    with_old_key = await acme_client.post(old_kid, key=old_key)
    lookup = await acme_client.post(
        acme_client.directory["newAccount"], {"onlyReturnExisting": True}, use_jwk=True
    )

    assert changed.status_code == 200, changed.text
    assert changed.headers["Location"] == old_kid
    assert with_new_key.status_code == 200
    # The old (P-256) key no longer matches the account, whose key is now Ed25519.
    assert problem(with_old_key) in ("malformed", "badSignatureAlgorithm")
    assert lookup.headers["Location"] == old_kid
    account = await AcmeAccount.get(id=old_kid.rsplit("/", 1)[1])
    assert account.jwk_thumbprint == thumbprint(jwk_of(new_key.public_key()))
    entry = await AuditLog.get(action="acme.account.key_change")
    assert entry.details == {
        "old_thumbprint": thumbprint(jwk_of(old_key.public_key())),  # type: ignore[arg-type]
        "new_thumbprint": account.jwk_thumbprint,
    }


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ("account", "unauthorized"),
        ("old_key", "unauthorized"),
        ("inner_url", "malformed"),
        ("inner_nonce", "malformed"),
        ("same_key", "malformed"),
    ],
)
async def test_key_change_refused(acme_client: AcmeClient, case: str, code: str) -> None:
    new_key = ec.generate_private_key(ec.SECP256R1())
    options: dict[str, Any] = {}
    if case == "account":
        options["account"] = f"{BASE}/acme/acct/00000000-0000-0000-0000-000000000000"
    elif case == "old_key":
        options["old_jwk"] = jwk_of(ec.generate_private_key(ec.SECP256R1()).public_key())
    elif case == "inner_url":
        options["inner_url"] = f"{BASE}/acme/new-account"
    elif case == "inner_nonce":
        options["inner_extra"] = {"nonce": "abc"}
    elif case == "same_key":
        new_key = acme_client.key  # type: ignore[assignment]
    old_thumbprint = (
        await AcmeAccount.get(id=(acme_client.kid or "").rsplit("/", 1)[1])
    ).jwk_thumbprint

    response = await acme_client.key_change(new_key, **options)

    assert problem(response) == code
    account = await AcmeAccount.get(id=(acme_client.kid or "").rsplit("/", 1)[1])
    assert account.jwk_thumbprint == old_thumbprint


async def test_key_change_to_the_key_of_another_account(
    acme_client: AcmeClient, client: AsyncClient
) -> None:
    other = AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))
    await other.register()

    response = await acme_client.key_change(other.key)

    assert response.status_code == 409 and problem(response) == "malformed"
    assert response.headers["Location"] == other.kid


# --- EAB keys: API ----------------------------------------------------------------------------

EAB_API = "/api/v1/acme/eab"


@pytest.mark.usefixtures("client")
async def test_eab_keys_api(client: AsyncClient) -> None:
    import base64

    from h42pki.models import EnrollmentCredential

    single = await client.post(EAB_API, json={"description": "web"})
    reusable = await client.post(EAB_API, json={"max_uses": None, "expires_in_hours": 24})
    kid, key = single.json()["kid"], single.json()["hmac_key"]
    listing = await client.get(EAB_API)
    shown = await client.get(f"{EAB_API}/{kid}")
    disabled = await client.post(f"{EAB_API}/{kid}/disable")
    enabled = await client.post(f"{EAB_API}/{kid}/enable")
    deleted = await client.delete(f"{EAB_API}/{kid}")
    missing = await client.get(f"{EAB_API}/{kid}")

    assert single.status_code == 201
    assert len(base64.urlsafe_b64decode(key + "==")) == 32
    assert single.json()["details"]["max_uses"] == 1 and single.json()["details"]["usable"]
    assert reusable.json()["details"]["max_uses"] is None
    assert key not in listing.text and key not in shown.text
    assert shown.json()["description"] == "web"
    assert disabled.json()["status"] == "disabled" and not disabled.json()["usable"]
    assert enabled.json()["status"] == "active"
    assert deleted.status_code == 204 and missing.status_code == 404
    stored = await EnrollmentCredential.get(identifier=reusable.json()["kid"])
    assert stored.sealed_secret is not None
    assert base64.urlsafe_b64decode(reusable.json()["hmac_key"] + "==") not in stored.sealed_secret
    audit = " ".join(str(e.details) for e in await AuditLog.filter(action__startswith="acme.eab"))
    assert key not in audit and reusable.json()["hmac_key"] not in audit
    actions = await AuditLog.filter(action__startswith="acme.eab").values_list("action", flat=True)
    assert set(actions) == {
        "acme.eab.create", "acme.eab.disable", "acme.eab.enable", "acme.eab.delete",
    }  # fmt: skip


@pytest.mark.usefixtures("client")
@pytest.mark.parametrize(
    "body", [{"max_uses": 0}, {"expires_in_hours": 0}, {"nope": 1}, {"description": "x" * 300}]
)
async def test_eab_keys_invalid(client: AsyncClient, body: dict[str, Any]) -> None:
    assert (await client.post(EAB_API, json=body)).status_code == 422
