"""Retention and cleanup of the database (ADR-0023): the daily `cleanup` task and
`h42pki maintenance run`.

- pending requests: ``expired`` after ``issuance.pending_expiry_days``, kept and visible;
- ACME nonces (expired) and SCEP nonces (after 30 days): deleted;
- ACME orders without certificate: deleted ``acme.order_retention_days`` after their expiry,
  with their authorizations and challenges (cascade);
- SCEP challenges and EAB keys expired, used up or disabled: deleted
  ``enrollment.credential_retention_days`` after the event (an ACME account keeps a null link);
- audit log: entries older than ``audit.retention_days`` deleted (null, the default: never);
- never deleted: certificates, CRLs, EST accounts, stored EST keys, SCEP transactions.

Each run writes one summary in the audit (a count per category), never one entry per object.
"""

import logging
from datetime import UTC, datetime, timedelta

from tortoise.expressions import F, Q
from tortoise.models import Model
from tortoise.transactions import in_transaction

from h42pki.core.retention import cutoff
from h42pki.models import (
    AcmeNonce,
    AcmeOrder,
    AuditLog,
    CertificateRequest,
    CredentialKind,
    CredentialStatus,
    EnrollmentCredential,
    RequestStatus,
    ScepNonce,
)
from h42pki.services.settings import SettingsService

log = logging.getLogger(__name__)

SYSTEM_ACTOR = "system"
# A replayed SCEP message is refused by its expired signer anyway (ADR-0019).
SCEP_NONCE_RETENTION = timedelta(days=30)
# Credentials of the protocols that are deleted; EST accounts are never (an operator manages them).
DELETABLE_CREDENTIALS = (CredentialKind.SCEP_CHALLENGE, CredentialKind.ACME_EAB)


async def _expire_requests(now: datetime, days: int) -> int:
    reason = f"expired: no decision within {days} days"
    return await CertificateRequest.filter(
        status=RequestStatus.PENDING, created_at__lt=cutoff(now, days)
    ).update(
        status=RequestStatus.EXPIRED,
        decided_at=now,
        decided_by=SYSTEM_ACTOR,
        rejection_reason=reason,
    )


async def _delete(model: type[Model], condition: Q) -> int:
    """Delete the rows of ``model`` matching ``condition``; returns their number (the count of a
    queryset delete also counts the rows changed by ON DELETE CASCADE / SET NULL)."""
    ids = await model.filter(condition).values_list("id", flat=True)
    if ids:
        await model.filter(id__in=ids).delete()
    return len(ids)


async def _delete_orders(now: datetime, days: int) -> int:
    # Orders with a certificate stay: replaces, ARI and history (ADR-0020).
    return await _delete(
        AcmeOrder, Q(certificate_id__isnull=True) & Q(expires_at__lt=cutoff(now, days))
    )


async def _delete_credentials(now: datetime, days: int) -> int:
    before = cutoff(now, days)
    expired = Q(expires_at__lt=before)
    used_up = (
        Q(max_uses__isnull=False)
        & Q(use_count__gte=F("max_uses"))
        & (Q(last_used_at__lt=before) | (Q(last_used_at__isnull=True) & Q(updated_at__lt=before)))
    )
    disabled = Q(status=CredentialStatus.DISABLED) & Q(updated_at__lt=before)
    return await _delete(
        EnrollmentCredential, Q(kind__in=DELETABLE_CREDENTIALS) & (expired | used_up | disabled)
    )


async def cleanup(now: datetime | None = None) -> dict[str, int]:
    """One pass of the retention rules; returns the count per category (also audited)."""
    now = now or datetime.now(UTC)
    settings = await SettingsService().effective()
    counts: dict[str, int] = {}
    async with in_transaction():
        counts["requests_expired"] = await _expire_requests(
            now, settings.issuance.pending_expiry_days
        )
        counts["acme_nonces"] = await AcmeNonce.filter(expires_at__lte=now).delete()
        counts["scep_nonces"] = await ScepNonce.filter(
            created_at__lt=now - SCEP_NONCE_RETENTION
        ).delete()
        counts["acme_orders"] = await _delete_orders(now, settings.acme.order_retention_days)
        counts["credentials"] = await _delete_credentials(
            now, settings.enrollment.credential_retention_days
        )
        retention = settings.audit.retention_days
        counts["audit_entries"] = (
            await AuditLog.filter(timestamp__lt=cutoff(now, retention)).delete()
            if retention is not None
            else 0
        )
        # After the audit purge: the summary of this pass is never purged by itself.
        await AuditLog.record(
            actor=SYSTEM_ACTOR,
            action="maintenance.cleanup",
            object_type="database",
            object_id="cleanup",
            details=counts,
        )
    if any(counts.values()):
        log.info("cleanup: %s", ", ".join(f"{k} {v}" for k, v in counts.items() if v))
    return counts
