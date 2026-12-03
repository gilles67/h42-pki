"""ACME rate limits (B60, ADR-0021): ``rateLimited`` problems (RFC 8555 section 6.7) with
``Retry-After``, audited once per period and key by the limiter."""

from datetime import datetime
from uuid import UUID

from h42pki.core.acme.errors import AcmeError
from h42pki.core.settings_schema import AcmeSettings
from h42pki.models import AcmeAuthorization, AuthorizationStatus
from h42pki.services.rate_limit import Category, Exceeded, Limit, RateLimiter

# A full set of pending authorizations frees up as orders are validated or expire.
PENDING_RETRY_AFTER_SECONDS = 300


def rate_limited(detail: str, retry_after: int) -> AcmeError:
    return AcmeError("rateLimited", detail, headers={"Retry-After": str(retry_after)})


async def _refuse(
    limiter: RateLimiter, category: str, key: str, limit: Limit, exceeded: Exceeded, detail: str
) -> None:
    await limiter.audit_exceeded(category, key, limit, exceeded)
    raise rate_limited(detail, exceeded.retry_after)


async def check_new_account(limiter: RateLimiter, settings: AcmeSettings, client: str) -> None:
    """One more account created from this address."""
    limit = Limit.per_hour(settings.new_accounts_per_hour)
    exceeded = limiter.hit(Category.ACME_NEW_ACCOUNT, client, limit)
    if exceeded is not None:
        await _refuse(
            limiter, Category.ACME_NEW_ACCOUNT, client, limit, exceeded,
            "too many new accounts from this address, retry later",
        )  # fmt: skip


async def check_new_order(
    limiter: RateLimiter,
    settings: AcmeSettings,
    account_id: UUID,
    *,
    identifiers: int,
    now: datetime,
) -> None:
    """Failed validations, pending authorizations, then the order rate of this account."""
    key = str(account_id)
    failures = Limit.per_hour(settings.failed_validations_per_hour)
    blocked = limiter.blocked(Category.ACME_FAILED_VALIDATION, key, failures)
    if blocked is not None:
        await _refuse(
            limiter, Category.ACME_FAILED_VALIDATION, key, failures, blocked,
            "too many failed validations for this account, retry later",
        )  # fmt: skip
    pending = await AcmeAuthorization.filter(
        order__account_id=account_id,
        status=AuthorizationStatus.PENDING,
        expires_at__gt=now,
    ).count()
    if pending + identifiers > settings.max_pending_authorizations:
        raise rate_limited(
            f"this account has {pending} pending authorizations "
            f"(at most {settings.max_pending_authorizations}): finish or let them expire",
            PENDING_RETRY_AFTER_SECONDS,
        )
    limit = Limit.per_hour(settings.new_orders_per_hour)
    exceeded = limiter.hit(Category.ACME_NEW_ORDER, key, limit)
    if exceeded is not None:
        await _refuse(
            limiter, Category.ACME_NEW_ORDER, key, limit, exceeded,
            "too many new orders for this account, retry later",
        )  # fmt: skip


def record_failed_validation(
    limiter: RateLimiter, settings: AcmeSettings, account_id: UUID
) -> None:
    """A challenge of this account failed: counted, never refused here."""
    limiter.hit(
        Category.ACME_FAILED_VALIDATION,
        str(account_id),
        Limit.per_hour(settings.failed_validations_per_hour),
    )
