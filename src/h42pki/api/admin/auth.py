"""Authentication of the admin API by bearer token, and roles (ADR-0022).

Every admin route declares the role it needs through one of the dependencies below: the
inventory test (``tests/integration/test_admin_auth.py``) fails on a route under ``/api/v1``
without one. A missing, malformed, unknown, expired or revoked token gets the same 401; a valid
token with too small a role gets 403. Failures are counted per client address
(``server.auth_failures_per_minute``): beyond, 429 instead of 401. A valid token is never slowed
down by the failures of others behind the same address.
"""

import logging
from collections.abc import Awaitable, Callable
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from h42pki.api.client_ip import request_ip_key
from h42pki.core.admin_tokens import Role
from h42pki.errors import Forbidden, Unauthorized
from h42pki.services.admin_tokens import AdminTokenService, Caller
from h42pki.services.rate_limit import Category, Limit, RateLimiter
from h42pki.services.settings import SettingsService

log = logging.getLogger(__name__)

ROLE_MARKER = "__h42_role__"
UNAUTHORIZED_DETAIL = "a valid admin token is required (Authorization: Bearer h42adm_...)"

bearer_scheme = HTTPBearer(
    auto_error=False,
    scheme_name="AdminToken",
    description="Admin token created by `h42pki token create` (ADR-0022).",
)


async def _authenticate(
    request: Request, credentials: HTTPAuthorizationCredentials | None
) -> Caller:
    caller = None
    if credentials is not None and credentials.scheme.lower() == "bearer":
        caller = await AdminTokenService().authenticate(credentials.credentials)
    if caller is not None:
        return caller
    await count_failure(request, what="failed authentications")
    raise Unauthorized(UNAUTHORIZED_DETAIL)


async def count_failure(request: Request, *, what: str) -> None:
    """One more failed authentication from this address: RateLimited beyond the limit."""
    key = request_ip_key(request)
    log.info("admin API: authentication refused from %s", key)
    limiter: RateLimiter = request.app.state.rate_limiter
    settings = (await SettingsService().effective()).server
    await limiter.check(
        Category.ADMIN_AUTH_FAILURE,
        key,
        Limit.per_minute(settings.auth_failures_per_minute),
        what=what,
    )


def _requirement(role: Role) -> Callable[..., Awaitable[Caller]]:
    async def dependency(
        request: Request,
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
    ) -> Caller:
        caller = await _authenticate(request, credentials)
        if not caller.role.satisfies(role):
            raise Forbidden(f"this operation needs the {role.value} role")
        return caller

    dependency.__name__ = f"require_{role.value}"
    setattr(dependency, ROLE_MARKER, role)
    return dependency


# One function per role: FastAPI caches a dependency per callable within a request.
REQUIREMENTS: dict[Role, Callable[..., Awaitable[Caller]]] = {
    role: _requirement(role) for role in Role
}


def require(role: Role) -> Callable[..., Awaitable[Caller]]:
    return REQUIREMENTS[role]


def _actor(role: Role) -> Callable[..., Awaitable[str]]:
    requirement = REQUIREMENTS[role]

    async def actor(caller: Annotated[Caller, Depends(requirement)]) -> str:
        return caller.actor

    actor.__name__ = f"{role.value}_actor"
    return actor


ReadCaller = Annotated[Caller, Depends(REQUIREMENTS[Role.READ])]
OperatorCaller = Annotated[Caller, Depends(REQUIREMENTS[Role.OPERATOR])]
AdminCaller = Annotated[Caller, Depends(REQUIREMENTS[Role.ADMIN])]
ReadActor = Annotated[str, Depends(_actor(Role.READ))]
OperatorActor = Annotated[str, Depends(_actor(Role.OPERATOR))]
AdminActor = Annotated[str, Depends(_actor(Role.ADMIN))]
READ = Depends(REQUIREMENTS[Role.READ])  # for routes that only read: dependencies=[READ]


def may_handle_ca(caller: Caller) -> bool:
    """A CA certificate (profile sub_ca) is submitted, approved or revoked by an admin only."""
    return caller.role.satisfies(Role.ADMIN)
