"""ACME accounts (RFC 8555 section 7.3): open to every client unless acme.require_eab, keyChange."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from tortoise.exceptions import IntegrityError
from tortoise.transactions import in_transaction

from h42pki.core.acme import jws as acme_jws
from h42pki.core.acme.errors import AcmeError
from h42pki.core.acme.jws import thumbprint
from h42pki.errors import Conflict, NotFound
from h42pki.models import AccountStatus, AcmeAccount, AcmeOrder, AuditLog, EnrollmentCredential
from h42pki.services.acme.auth import AcmeRequest
from h42pki.services.acme.context import PREFIX, AcmeContext
from h42pki.services.acme.eab import EabService
from h42pki.services.acme.limits import check_new_account
from h42pki.services.acme.payloads import AccountUpdate, NewAccount, payload
from h42pki.services.rate_limit import RateLimiter

MAX_CONTACTS = 10
INVALID_BINDING = "the external account binding is not valid"
_DUMMY_KEY = bytes(32)  # same work when the kid is unknown
# One address per mailto URI, without header fields (RFC 8555 section 7.3).
_MAILTO = re.compile(r"^mailto:[^@\s?,;<>\"]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


async def eab_kid_of(account: AcmeAccount) -> str | None:
    """kid of the EAB key the account was opened with (None if none, or deleted since)."""
    if account.eab_credential_id is None:
        return None
    credential = await EnrollmentCredential.get_or_none(id=account.eab_credential_id)
    return credential.identifier if credential is not None else None


def actor_of(account: AcmeAccount) -> str:
    return f"acme:{account.id}"


def _contacts(values: list[str] | None) -> list[str]:
    contacts = list(values or [])
    if len(contacts) > MAX_CONTACTS:
        raise AcmeError("malformed", f"at most {MAX_CONTACTS} contacts")
    for contact in contacts:
        if not isinstance(contact, str) or not contact.startswith("mailto:"):
            raise AcmeError("unsupportedContact", "only mailto: contacts are supported")
        if not _MAILTO.fullmatch(contact):
            raise AcmeError("invalidContact", "a mailto: contact holds one e-mail address")
    return contacts


@dataclass(frozen=True)
class AccountResult:
    account: AcmeAccount
    created: bool


class AccountService:
    @staticmethod
    def document(context: AcmeContext, account: AcmeAccount) -> dict[str, Any]:
        document: dict[str, Any] = {
            "status": account.status.value,
            "contact": list(account.contact),
            "orders": context.orders_url(account.id),
        }
        if account.tos_agreed_at is not None:
            document["termsOfServiceAgreed"] = True
        return document

    async def new_account(
        self,
        context: AcmeContext,
        request: AcmeRequest,
        eab: EabService | None = None,
        *,
        limiter: RateLimiter | None = None,
        client: str = "unknown",
    ) -> AccountResult:
        """Create the account of the key, or return the existing one (200, RFC 8555 7.3.1).

        An existing account is returned as it is, whatever acme.require_eab (existing accounts
        keep working); a new one needs an external account binding when acme.require_eab is true,
        and one given anyway is checked and recorded.
        """
        body = payload(NewAccount, request.payload)
        key_thumbprint = thumbprint(request.jwk)
        existing = await AcmeAccount.get_or_none(jwk_thumbprint=key_thumbprint)
        if existing is not None:
            if existing.status is not AccountStatus.VALID:
                raise AcmeError("unauthorized", f"the account is {existing.status.value}")
            return AccountResult(existing, False)
        if body.onlyReturnExisting:
            raise AcmeError("accountDoesNotExist", "no account has this key")
        if limiter is not None:  # only a creation counts (ADR-0021)
            await check_new_account(limiter, context.settings, client)
        terms = context.settings.terms_of_service_url
        if terms and not body.termsOfServiceAgreed:
            raise AcmeError("malformed", "the terms of service must be agreed to")
        contacts = _contacts(body.contact)
        eab = eab or EabService()
        credential: EnrollmentCredential | None = None
        if body.externalAccountBinding is not None:
            credential = await self._check_binding(
                context, request, body.externalAccountBinding, eab
            )
        elif context.settings.require_eab:
            raise AcmeError(
                "externalAccountRequired", "a new account needs an external account binding"
            )
        try:
            async with in_transaction():
                account = await AcmeAccount.create(
                    jwk=request.jwk,
                    jwk_thumbprint=key_thumbprint,
                    contact=contacts,
                    tos_agreed_at=datetime.now(UTC)
                    if terms and body.termsOfServiceAgreed
                    else None,
                    eab_credential=credential,
                )
                if credential is not None:
                    try:
                        await eab.consume(credential, actor=actor_of(account))
                    except Conflict:  # used meanwhile: nothing is created
                        raise AcmeError("unauthorized", INVALID_BINDING) from None
                await AuditLog.record(
                    actor=actor_of(account),
                    action="acme.account.create",
                    object_type="acme_account",
                    object_id=account.id,
                    details={
                        "jwk_thumbprint": key_thumbprint,
                        "contacts": len(contacts),
                        "eab_kid": credential.identifier if credential is not None else None,
                    },
                )
        except IntegrityError:  # created meanwhile by the same key
            return AccountResult(await AcmeAccount.get(jwk_thumbprint=key_thumbprint), False)
        return AccountResult(account, True)

    @staticmethod
    async def _check_binding(
        context: AcmeContext, request: AcmeRequest, binding: dict[str, Any], eab: EabService
    ) -> EnrollmentCredential:
        """RFC 8555 7.3.4: a MAC with the EAB key over the jwk of the request; a usable key.

        Unknown, disabled, expired or exhausted key, or wrong MAC: one same answer.
        """
        inner = acme_jws.parse_nested(binding, kind="eab")
        if inner.url != context.url(f"{PREFIX}/new-account"):
            raise AcmeError(
                "malformed", "the url of the external account binding is not newAccount"
            )
        if inner.json_payload() != request.jws.jwk:
            raise AcmeError("malformed", "the external account binding must sign the jwk itself")
        credential = await eab.usable(inner.kid or "")
        key = await eab.mac_key(credential) if credential is not None else _DUMMY_KEY
        if not acme_jws.verify_mac(inner, key) or credential is None:
            raise AcmeError("unauthorized", INVALID_BINDING)
        return credential

    @staticmethod
    def _own(request: AcmeRequest, account_id: UUID) -> AcmeAccount:
        account = request.signed_account
        if account.id != account_id:
            raise AcmeError("unauthorized", "this is not the account of the key")
        return account

    async def update(
        self, context: AcmeContext, request: AcmeRequest, account_id: UUID
    ) -> AcmeAccount:
        """POST-as-GET reads; ``contact`` replaces the contacts; ``status: deactivated``."""
        account = self._own(request, account_id)
        if request.payload is None:
            return account
        body = payload(AccountUpdate, request.payload)
        changes: dict[str, Any] = {}
        if body.contact is not None:
            account.contact = _contacts(body.contact)
            changes["contacts"] = len(account.contact)
        if body.status == "deactivated":
            account.status = AccountStatus.DEACTIVATED
            changes["status"] = "deactivated"
        if changes:
            async with in_transaction():
                await account.save()
                await AuditLog.record(
                    actor=actor_of(account),
                    action="acme.account.deactivate"
                    if body.status == "deactivated"
                    else "acme.account.update",
                    object_type="acme_account",
                    object_id=account.id,
                    details=changes,
                )
        return account

    async def orders(
        self, context: AcmeContext, request: AcmeRequest, account_id: UUID
    ) -> list[str]:
        """URLs of the orders of the account (RFC 8555 7.1.2.1), most recent first."""
        account = self._own(request, account_id)
        orders = await AcmeOrder.filter(account_id=account.id).order_by("-created_at").limit(1000)
        return [context.order_url(order.id) for order in orders]

    async def key_change(self, context: AcmeContext, request: AcmeRequest) -> AcmeAccount:
        """RFC 8555 section 7.3.5: the outer JWS (old key) holds a JWS signed by the new key."""
        account = request.signed_account
        inner = acme_jws.parse_nested(request.payload, kind="key_change")
        if inner.url != request.jws.url:
            raise AcmeError("malformed", "the inner url is not the url of the keyChange request")
        new_key = acme_jws.public_key(inner.jwk or {})
        acme_jws.verify(inner, new_key)
        body = inner.json_payload()
        if not isinstance(body, dict) or not isinstance(body.get("oldKey"), dict):
            raise AcmeError("malformed", "the inner payload must hold account and oldKey")
        if body.get("account") != context.account_url(account.id):
            raise AcmeError("unauthorized", "the inner account is not the account of the kid")
        old_thumbprint = account.jwk_thumbprint
        if thumbprint(body["oldKey"]) != old_thumbprint:
            raise AcmeError("unauthorized", "oldKey is not the current key of the account")
        new_jwk = acme_jws.jwk_of(new_key)
        new_thumbprint = thumbprint(new_jwk)
        if new_thumbprint == old_thumbprint:
            raise AcmeError("malformed", "the new key is the current key")
        holder = await AcmeAccount.get_or_none(jwk_thumbprint=new_thumbprint)
        if holder is not None:
            raise AcmeError(
                "malformed",
                "the new key is the key of another account",
                status=409,
                headers={"Location": context.account_url(holder.id)},
            )
        try:
            async with in_transaction():
                updated = await AcmeAccount.filter(
                    id=account.id, jwk_thumbprint=old_thumbprint
                ).update(jwk=new_jwk, jwk_thumbprint=new_thumbprint)
                if not updated:
                    raise AcmeError("unauthorized", "the key of the account changed meanwhile")
                await AuditLog.record(
                    actor=actor_of(account),
                    action="acme.account.key_change",
                    object_type="acme_account",
                    object_id=account.id,
                    details={"old_thumbprint": old_thumbprint, "new_thumbprint": new_thumbprint},
                )
        except IntegrityError:  # the same new key registered meanwhile
            raise AcmeError(
                "malformed", "the new key is the key of another account", status=409
            ) from None
        return await AcmeAccount.get(id=account.id)

    # --- administration (API, CLI) --------------------------------------------------------

    @staticmethod
    async def list() -> list[AcmeAccount]:
        return await AcmeAccount.all().order_by("-created_at")

    @staticmethod
    async def get(account_id: UUID) -> AcmeAccount:
        account = await AcmeAccount.get_or_none(id=account_id)
        if account is None:
            raise NotFound(f"no ACME account {account_id}")
        return account

    async def deactivate(self, account_id: UUID, *, actor: str) -> AcmeAccount:
        account = await self.get(account_id)
        if account.status is AccountStatus.VALID:
            async with in_transaction():
                account.status = AccountStatus.DEACTIVATED
                await account.save()
                await AuditLog.record(
                    actor=actor,
                    action="acme.account.deactivate",
                    object_type="acme_account",
                    object_id=account.id,
                    details={"status": "deactivated"},
                )
        return account
