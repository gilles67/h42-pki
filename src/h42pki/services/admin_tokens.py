"""Tokens of the admin API (ADR-0022): created and revoked by the CLI only, checked per request.

A token is shown once, when created; only its SHA-256 is stored. The token itself never reaches a
log, an exception or the audit: the audit names the token by its name and shown prefix.
"""

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from tortoise.exceptions import IntegrityError
from tortoise.transactions import in_transaction

from h42pki.core.admin_tokens import (
    MAX_EXPIRES_IN_DAYS,
    NAME_PATTERN,
    Role,
    hash_matches,
    hash_token,
    is_well_formed,
    new_token,
    shown_prefix,
)
from h42pki.errors import Conflict, InvalidRequest, NotFound
from h42pki.models import AdminToken, AuditLog

log = logging.getLogger(__name__)

LAST_USED_RESOLUTION = timedelta(minutes=1)
_NAME = re.compile(NAME_PATTERN)


@dataclass(frozen=True)
class Caller:
    """Who calls the admin API: the token's name and role."""

    name: str
    role: Role

    @property
    def actor(self) -> str:
        """The audit actor of an API call."""
        return f"token:{self.name}"


def token_state(token: AdminToken, now: datetime) -> str:
    if token.revoked_at is not None:
        return "revoked"
    if token.expires_at is not None and token.expires_at <= now:
        return "expired"
    return "active"


class AdminTokenService:
    async def create(
        self, name: str, role: Role, *, expires_in_days: int | None, actor: str
    ) -> tuple[AdminToken, str]:
        """A new token and its clear text, to show **once**."""
        if not _NAME.fullmatch(name):
            raise InvalidRequest(
                "token name: 1 to 64 lowercase letters, digits or hyphens, not starting with a "
                "hyphen"
            )
        if expires_in_days is not None and not 1 <= expires_in_days <= MAX_EXPIRES_IN_DAYS:
            raise InvalidRequest(f"expiry: 1 to {MAX_EXPIRES_IN_DAYS} days")
        clear = new_token()
        expires_at = (
            datetime.now(UTC) + timedelta(days=expires_in_days)
            if expires_in_days is not None
            else None
        )
        try:
            async with in_transaction():
                token = await AdminToken.create(
                    name=name,
                    role=role,
                    prefix=shown_prefix(clear),
                    token_hash=hash_token(clear),
                    created_by=actor,
                    expires_at=expires_at,
                )
                await self._audit(
                    actor,
                    "admin.token.create",
                    token,
                    {"expires_at": expires_at.isoformat() if expires_at else None},
                )
        except IntegrityError:
            raise Conflict(f"a token named {name!r} already exists") from None
        return token, clear

    async def list(self) -> list[AdminToken]:
        return await AdminToken.all()

    async def get(self, name: str) -> AdminToken:
        token = await AdminToken.get_or_none(name=name)
        if token is None:
            raise NotFound(f"no admin token named {name!r}")
        return token

    async def revoke(self, name: str, *, actor: str) -> AdminToken:
        """At once, for good: the next request with this token gets 401."""
        token = await self.get(name)
        now = datetime.now(UTC)
        async with in_transaction():
            updated = await AdminToken.filter(id=token.id, revoked_at=None).update(revoked_at=now)
            if not updated:
                raise Conflict(f"the token {name!r} is already revoked")
            token.revoked_at = now
            await self._audit(actor, "admin.token.revoke", token, {})
        return token

    async def authenticate(self, presented: str) -> Caller | None:
        """The caller of a valid token; None for a malformed, unknown, expired or revoked one
        (the caller cannot tell which)."""
        if not is_well_formed(presented):
            return None
        token = await AdminToken.get_or_none(token_hash=hash_token(presented))
        if token is None or not hash_matches(presented, token.token_hash):
            return None
        now = datetime.now(UTC)
        if token_state(token, now) != "active":
            return None
        await self._touch(token, now)
        return Caller(token.name, Role(token.role))

    @staticmethod
    async def _touch(token: AdminToken, now: datetime) -> None:
        """``last_used_at`` at most once a minute: one write per minute, not per request."""
        last = token.last_used_at
        if last is not None and now - last < LAST_USED_RESOLUTION:
            return
        await AdminToken.filter(id=token.id, last_used_at=last).update(last_used_at=now)

    @staticmethod
    async def _audit(actor: str, action: str, token: AdminToken, details: dict[str, Any]) -> None:
        await AuditLog.record(
            actor=actor,
            action=action,
            object_type="admin_token",
            object_id=token.id,
            details={
                "name": token.name,
                "role": Role(token.role).value,
                "prefix": token.prefix,
                **details,
            },
        )
