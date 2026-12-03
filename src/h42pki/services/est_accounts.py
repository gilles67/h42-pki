"""EST accounts (HTTP Basic, ADR-0018): created and managed by the CLI and the admin API.

A password is hashed with scrypt (core/passwords.py) in a thread; it is never stored, logged,
audited nor returned, except a generated one, shown once to whoever created it.
"""

import asyncio
import builtins
import logging
from dataclasses import dataclass
from datetime import UTC, datetime

from tortoise.transactions import in_transaction

from h42pki.core.passwords import (
    USERNAME,
    InvalidPassword,
    check_password,
    generate_password,
    hash_password,
    verify_password,
)
from h42pki.errors import Conflict, InvalidRequest, NotFound
from h42pki.models import AuditLog, CredentialKind, CredentialStatus, EnrollmentCredential
from h42pki.services.credentials import (
    LockoutPolicy,
    clear_failures,
    is_locked,
    record_failure,
)
from h42pki.services.rate_limit import Category, RateLimiter

log = logging.getLogger(__name__)

SYSTEM_ACTOR = "system"


@dataclass(frozen=True, repr=False)
class AccountSecret:
    """An account and the password generated for it (None when the caller chose it)."""

    account: EnrollmentCredential
    generated_password: str | None

    def __repr__(self) -> str:
        return f"AccountSecret({self.account!r}, generated={self.generated_password is not None})"


def _check_username(username: str) -> str:
    if not USERNAME.fullmatch(username):
        raise InvalidRequest(
            "an EST user name has 1 to 64 letters, digits, dots, hyphens or underscores"
        )
    return username


def _password(password: str | None) -> tuple[str, str | None]:
    """The password to hash, and the generated one to show (None when chosen)."""
    if password is None:
        generated = generate_password()
        return generated, generated
    try:
        return check_password(password), None
    except InvalidPassword as exc:
        raise InvalidRequest(str(exc)) from None


def is_usable(account: EnrollmentCredential, now: datetime) -> bool:
    return account.status is CredentialStatus.ACTIVE and (
        account.expires_at is None or account.expires_at > now
    )


class EstAccountService:
    KIND = CredentialKind.EST_BASIC

    async def list(self) -> builtins.list[EnrollmentCredential]:
        return await EnrollmentCredential.filter(kind=self.KIND).order_by("identifier")

    async def get(self, username: str) -> EnrollmentCredential:
        account = await EnrollmentCredential.get_or_none(kind=self.KIND, identifier=username)
        if account is None:
            raise NotFound(f"no EST account named {username!r}")
        return account

    async def create(
        self,
        username: str,
        *,
        password: str | None = None,
        expires_at: datetime | None = None,
        description: str | None = None,
        actor: str,
    ) -> AccountSecret:
        _check_username(username)
        if expires_at is not None and expires_at <= datetime.now(UTC):
            raise InvalidRequest("expires_at must be in the future")
        secret, generated = _password(password)
        if await EnrollmentCredential.exists(kind=self.KIND, identifier=username):
            raise Conflict(f"an EST account named {username!r} already exists")
        digest = await asyncio.to_thread(hash_password, secret)
        async with in_transaction():
            account = await EnrollmentCredential.create(
                kind=self.KIND,
                identifier=username,
                secret_hash=digest,
                expires_at=expires_at,
                description=description,
                created_by=actor,
            )
            await self._audit(
                actor,
                "est.account.create",
                account,
                {
                    "expires_at": expires_at.isoformat() if expires_at is not None else None,
                    "password": "generated" if generated is not None else "chosen",
                },
            )
        return AccountSecret(account, generated)

    async def set_status(
        self, username: str, status: CredentialStatus, *, actor: str
    ) -> EnrollmentCredential:
        account = await self.get(username)
        action = (
            "est.account.enable" if status is CredentialStatus.ACTIVE else "est.account.disable"
        )
        async with in_transaction():
            await EnrollmentCredential.filter(id=account.id).update(status=status)
            await self._audit(actor, action, account, {})
        return await self.get(username)

    async def set_password(
        self, username: str, password: str | None = None, *, actor: str
    ) -> AccountSecret:
        account = await self.get(username)
        secret, generated = _password(password)
        digest = await asyncio.to_thread(hash_password, secret)
        async with in_transaction():
            await EnrollmentCredential.filter(id=account.id).update(secret_hash=digest)
            await self._audit(
                actor,
                "est.account.password",
                account,
                {"password": "generated" if generated is not None else "chosen"},
            )
        return AccountSecret(await self.get(username), generated)

    async def delete(self, username: str, *, actor: str) -> None:
        account = await self.get(username)
        async with in_transaction():
            await EnrollmentCredential.filter(id=account.id).delete()
            await self._audit(actor, "est.account.delete", account, {})

    async def authenticate(
        self,
        username: str,
        password: str,
        *,
        lockout: LockoutPolicy | None = None,
        limiter: RateLimiter | None = None,
    ) -> EnrollmentCredential | None:
        """The usable account with this password, or None; same answer whatever the reason.

        With ``lockout``, an account locked after repeated failures is refused **without** the
        scrypt computation (ADR-0021). A user name that does not exist is locked the same way,
        in the memory of ``limiter``, so that the behaviour does not reveal which accounts exist.
        """
        now = datetime.now(UTC)
        account = (
            await EnrollmentCredential.get_or_none(kind=self.KIND, identifier=username)
            if USERNAME.fullmatch(username)
            else None
        )
        memory_key = username[:64]
        if lockout is not None:
            if account is not None:
                locked = is_locked(account, now)
            else:
                locked = limiter is not None and limiter.lockout(
                    Category.EST_LOCKOUT, memory_key
                ).is_locked(now)
            if locked:
                return None
        stored = account.secret_hash if account is not None else None
        valid = await asyncio.to_thread(verify_password, password, stored)
        if account is not None and valid and is_usable(account, now):
            await clear_failures(account)
            await EnrollmentCredential.filter(id=account.id).update(last_used_at=now)
            account.last_used_at = now
            return account
        if lockout is not None:
            await self._failed(account, memory_key, lockout, limiter, now)
        return None

    async def _failed(
        self,
        account: EnrollmentCredential | None,
        memory_key: str,
        lockout: LockoutPolicy,
        limiter: RateLimiter | None,
        now: datetime,
    ) -> None:
        if account is not None:
            if await record_failure(account, lockout, now):
                log.warning(
                    "EST account %r locked until %s after %d failures",
                    account.identifier,
                    account.locked_until,
                    account.failed_attempts,
                )
                await self._audit(
                    SYSTEM_ACTOR,
                    "est.account.locked",
                    account,
                    {
                        "failures": account.failed_attempts,
                        "locked_until": account.locked_until.isoformat()
                        if account.locked_until
                        else None,
                    },
                )
        elif limiter is not None:
            before = limiter.lockout(Category.EST_LOCKOUT, memory_key)
            after = before.register_failure(
                threshold=lockout.threshold, duration=lockout.duration, now=now
            )
            limiter.set_lockout(Category.EST_LOCKOUT, memory_key, after)
            if after.newly_locked(before, now):
                log.info("EST: unknown user name locked after %d failures", after.failures)

    async def unlock(self, username: str, *, actor: str) -> EnrollmentCredential:
        """Release a locked account at once (``h42pki est account unlock``)."""
        account = await self.get(username)
        was_locked = is_locked(account, datetime.now(UTC))
        async with in_transaction():
            await clear_failures(account)
            await self._audit(actor, "est.account.unlock", account, {"was_locked": was_locked})
        return account

    @staticmethod
    async def _audit(
        actor: str, action: str, account: EnrollmentCredential, details: dict[str, object]
    ) -> None:
        await AuditLog.record(
            actor=actor,
            action=action,
            object_type="enrollment_credential",
            object_id=account.id,
            details={"kind": account.kind.value, "username": account.identifier, **details},
        )
