"""ACME lot 6b (ADR-0020): keyChange, external account binding, renewal information (ARI)."""

from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from httpx import AsyncClient

from h42pki.core.acme.jws import jwk_of, thumbprint
from h42pki.models import AcmeAccount, AuditLog
from tests.acme_client import AcmeClient
from tests.acme_fixtures import BASE, FakeChecker, problem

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


# --- external account binding -----------------------------------------------------------------


async def new_eab(client: AsyncClient, **body: Any) -> tuple[str, bytes]:
    import base64

    created = (await client.post(EAB_API, json=body)).json()
    return created["kid"], base64.urlsafe_b64decode(created["hmac_key"] + "==")


def new_client(client: AsyncClient) -> AcmeClient:
    return AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))


@pytest.mark.usefixtures("acme")
@pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
async def test_account_with_eab(client: AsyncClient, alg: str) -> None:
    kid, key = await new_eab(client)
    acme_client = new_client(client)

    response = await acme_client.register(eab=(kid, key), eab_alg=alg)

    assert response.status_code == 201, response.text
    account_id = response.headers["Location"].rsplit("/", 1)[1]
    shown = (await client.get(f"/api/v1/acme/accounts/{account_id}")).json()
    assert shown["eab_kid"] == kid
    assert (await client.get(f"{EAB_API}/{kid}")).json()["use_count"] == 1
    audit = " ".join(str(e.details) for e in await AuditLog.all())
    assert "acme.eab.use" in await AuditLog.all().values_list("action", flat=True)
    assert key.hex() not in audit


@pytest.mark.usefixtures("acme")
async def test_single_use_and_reusable_keys(client: AsyncClient) -> None:
    single = await new_eab(client)
    fleet = await new_eab(client, max_uses=None)

    first = await new_client(client).register(eab=single)
    second = await new_client(client).register(eab=single)
    fleet_results = [(await new_client(client).register(eab=fleet)).status_code for _ in range(3)]

    assert first.status_code == 201
    assert problem(second) == "unauthorized"
    assert fleet_results == [201, 201, 201]


@pytest.mark.usefixtures("acme")
async def test_refused_bindings_get_one_answer(client: AsyncClient) -> None:
    from datetime import UTC, datetime, timedelta

    import time_machine

    good = await new_eab(client)
    disabled = await new_eab(client)
    await client.post(f"{EAB_API}/{disabled[0]}/disable")
    expiring = await new_eab(client, expires_in_hours=1)
    cases = {
        "unknown": ("nope", good[1]),
        "wrong MAC": (good[0], b"x" * 32),
        "disabled": disabled,
    }
    answers = {}
    for name, binding in cases.items():
        response = await new_client(client).register(eab=binding)
        answers[name] = (response.status_code, response.json()["type"], response.json()["detail"])
    with time_machine.travel(datetime.now(UTC) + timedelta(hours=2)):
        response = await new_client(client).register(eab=expiring)
        answers["expired"] = (
            response.status_code,
            response.json()["type"],
            response.json()["detail"],
        )

    assert len(set(answers.values())) == 1, answers
    assert answers["unknown"][0] == 403 and answers["unknown"][1].endswith(":unauthorized")
    assert await AcmeAccount.all().count() == 0
    assert (await client.get(f"{EAB_API}/{good[0]}")).json()["use_count"] == 0


@pytest.mark.usefixtures("acme")
async def test_binding_must_sign_the_account_key(client: AsyncClient) -> None:
    from tests.acme_jws import eab_jws

    kid, key = await new_eab(client)
    acme_client = new_client(client)
    await acme_client.load()
    other_jwk = jwk_of(ec.generate_private_key(ec.SECP256R1()).public_key())
    wrong_payload = eab_jws(kid, key, other_jwk, url=acme_client.directory["newAccount"])
    wrong_url = eab_jws(
        kid, key, jwk_of(acme_client.key.public_key()), url=f"{BASE}/acme/new-order"
    )

    first = await acme_client.register(externalAccountBinding=wrong_payload)
    second = await acme_client.register(externalAccountBinding=wrong_url)

    assert problem(first) == "malformed" and problem(second) == "malformed"
    assert (await client.get(f"{EAB_API}/{kid}")).json()["use_count"] == 0


@pytest.mark.usefixtures("acme")
async def test_require_eab(client: AsyncClient) -> None:
    from h42pki.services.settings import SettingsService

    existing = new_client(client)
    assert (await existing.register()).status_code == 201
    await SettingsService().set("acme.require_eab", True, actor="cli")
    directory = (await client.get("/acme/directory")).json()
    refused = await new_client(client).register()
    still = await existing.get(existing.kid or "")
    again = await existing.register()  # newAccount of an existing key: no EAB needed
    accepted = await new_client(client).register(eab=await new_eab(client))

    assert directory["meta"]["externalAccountRequired"] is True
    assert problem(refused) == "externalAccountRequired" and refused.status_code == 403
    assert still.status_code == 200 and again.status_code == 200
    assert accepted.status_code == 201


@pytest.mark.usefixtures("acme")
async def test_deleted_key_keeps_the_account(client: AsyncClient) -> None:
    kid, key = await new_eab(client)
    acme_client = new_client(client)
    await acme_client.register(eab=(kid, key))

    await client.delete(f"{EAB_API}/{kid}")

    assert (await acme_client.get(acme_client.kid or "")).status_code == 200
    account_id = (acme_client.kid or "").rsplit("/", 1)[1]
    assert (await client.get(f"/api/v1/acme/accounts/{account_id}")).json()["eab_kid"] is None


# --- renewal information (ARI) and replaces ---------------------------------------------------


async def issued(acme_client: AcmeClient, app: Any, name: str, **payload: Any) -> Any:
    """(order document, leaf certificate) of a valid order for ``name``."""
    from cryptography import x509

    from tests.acme_client import b64url, csr_der
    from tests.acme_fixtures import validate_all

    created = await acme_client.post(
        acme_client.directory["newOrder"],
        {"identifiers": [{"type": "dns", "value": name}], **payload},
    )
    if created.status_code != 201:
        return created, None
    await validate_all(acme_client, app, created.json())
    key = ec.generate_private_key(ec.SECP256R1())
    final = await acme_client.post(
        created.json()["finalize"], {"csr": b64url(csr_der(key, [name]))}
    )
    chain = await acme_client.get(final.json()["certificate"])
    return created, x509.load_pem_x509_certificates(chain.content)[0]


async def renewal_info(client: AsyncClient, certificate: Any) -> Any:
    from h42pki.core.acme.ari import cert_id

    return await client.get(f"/acme/renewal-info/{cert_id(certificate)}")


async def test_renewal_info(acme_client: AcmeClient, app: Any, client: AsyncClient) -> None:
    from datetime import datetime

    directory = (await client.get("/acme/directory")).json()
    _, leaf = await issued(acme_client, app, "ari.example.test")

    response = await renewal_info(client, leaf)

    assert directory["renewalInfo"] == f"{BASE}/acme/renewal-info"
    assert response.status_code == 200 and response.headers["Retry-After"] == "21600"
    window = response.json()["suggestedWindow"]
    start = datetime.fromisoformat(window["start"])
    end = datetime.fromisoformat(window["end"])
    lifetime = leaf.not_valid_after_utc - leaf.not_valid_before_utc
    assert abs(start - (leaf.not_valid_before_utc + lifetime * 2 / 3)).total_seconds() < 1
    assert abs(end - (leaf.not_valid_before_utc + lifetime * 5 / 6)).total_seconds() < 1


@pytest.mark.usefixtures("revocable")
async def test_renewal_info_after_revocation(client: AsyncClient, app: Any) -> None:
    from datetime import UTC, datetime

    from cryptography.hazmat.primitives import serialization

    from tests.acme_client import b64url
    from tests.acme_fixtures import registered

    acme_client = await registered(client)
    _, leaf = await issued(acme_client, app, "revoked.example.test")
    der = leaf.public_bytes(serialization.Encoding.DER)
    await acme_client.post(acme_client.directory["revokeCert"], {"certificate": b64url(der)})

    window = (await renewal_info(client, leaf)).json()["suggestedWindow"]

    assert datetime.fromisoformat(window["end"]) < datetime.now(UTC)
    assert datetime.fromisoformat(window["start"]) < datetime.fromisoformat(window["end"])


@pytest.mark.usefixtures("acme")
@pytest.mark.parametrize(
    ("cert_id", "status"),
    [("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", 404), ("nope", 400), ("a.b.c", 400)],
)
async def test_renewal_info_errors(client: AsyncClient, cert_id: str, status: int) -> None:
    response = await client.get(f"/acme/renewal-info/{cert_id}")

    assert response.status_code == status and problem(response) == "malformed"


async def test_replaces(acme_client: AcmeClient, app: Any, client: AsyncClient) -> None:
    from h42pki.core.acme.ari import cert_id
    from h42pki.models import AcmeOrder

    _, leaf = await issued(acme_client, app, "replace.example.test")
    replaces = cert_id(leaf)
    other = AcmeClient(client, ec.generate_private_key(ec.SECP256R1()))
    await other.register()

    by_other = await other.post(
        other.directory["newOrder"],
        {"identifiers": [{"type": "dns", "value": "replace.example.test"}], "replaces": replaces},
    )
    first, renewed = await issued(acme_client, app, "replace.example.test", replaces=replaces)
    second, _ = await issued(acme_client, app, "replace.example.test", replaces=replaces)

    assert problem(by_other) == "unauthorized"
    assert first.status_code == 201 and first.json()["replaces"] == replaces
    assert renewed.serial_number != leaf.serial_number
    assert second.status_code == 409 and problem(second) == "alreadyReplaced"
    order = await AcmeOrder.get(id=first.headers["Location"].rsplit("/", 1)[1])
    assert order.replaces_id is not None


async def test_failed_replacement_frees_the_certificate(
    acme_client: AcmeClient, app: Any, checker: FakeChecker
) -> None:
    from h42pki.core.acme.ari import cert_id

    _, leaf = await issued(acme_client, app, "retry.example.test")
    replaces = cert_id(leaf)
    checker.failures = 3  # the replacing order fails its challenge
    failed = await acme_client.post(
        acme_client.directory["newOrder"],
        {"identifiers": [{"type": "dns", "value": "retry.example.test"}], "replaces": replaces},
    )
    from tests.acme_fixtures import validate_all

    await validate_all(acme_client, app, failed.json())
    assert (await acme_client.get(failed.headers["Location"])).json()["status"] == "invalid"

    retried, renewed = await issued(acme_client, app, "retry.example.test", replaces=replaces)

    assert retried.status_code == 201 and renewed is not None


async def test_regression_B61_one_active_replacement_in_the_database(
    acme_client: AcmeClient, app: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two newOrder with the same replaces at the same time: the database keeps only one, even
    when both pass the check before either inserts (the check is made to pass here)."""
    from h42pki.core.acme.ari import cert_id
    from h42pki.models import AcmeOrder, OrderStatus
    from h42pki.services.acme.orders import OrderService

    _, leaf = await issued(acme_client, app, "race.example.test")
    replaces = cert_id(leaf)
    original = OrderService._replaced

    async def unchecked(self: OrderService, account: Any, text: str) -> Any:
        from h42pki.services.acme.ari import certificate_of

        await original(self, account, text)  # still checks ownership
        return await certificate_of(text)

    monkeypatch.setattr(OrderService, "_replaced", unchecked)
    body = {"identifiers": [{"type": "dns", "value": "race.example.test"}], "replaces": replaces}

    first = await acme_client.post(acme_client.directory["newOrder"], body)
    second = await acme_client.post(acme_client.directory["newOrder"], body)

    assert first.status_code == 201
    assert second.status_code == 409 and problem(second) == "alreadyReplaced"
    holders = await AcmeOrder.filter(replacing__isnull=False)
    assert len(holders) == 1 and holders[0].status is OrderStatus.PENDING


async def test_regression_B61_concurrent_new_orders(acme_client: AcmeClient, app: Any) -> None:
    import asyncio

    from h42pki.core.acme.ari import cert_id

    _, leaf = await issued(acme_client, app, "both.example.test")
    body = {
        "identifiers": [{"type": "dns", "value": "both.example.test"}],
        "replaces": cert_id(leaf),
    }

    answers = await asyncio.gather(
        *(acme_client.post(acme_client.directory["newOrder"], body) for _ in range(2))
    )

    assert sorted(answer.status_code for answer in answers) == [201, 409]
