"""Scheduled tasks: CRL, expired status (B34), purge (B44), parent check (ADR-0017), SCEP RA
(ADR-0019), ACME validations and nonces (ADR-0020)."""

import logging

from h42pki.keystore import KeyStore
from h42pki.services.acme.nonces import NonceService
from h42pki.services.acme.validation import AcmeValidation
from h42pki.services.authority import AuthorityService
from h42pki.services.backup import periodic_backup
from h42pki.services.cleanup import cleanup
from h42pki.services.crl import CrlService
from h42pki.services.maintenance import MaintenanceService
from h42pki.services.parent_check import ParentCheckService
from h42pki.services.rate_limit import RateLimiter
from h42pki.services.scep_ra import ScepRaManager
from h42pki.tasks.periodic import PeriodicTask

log = logging.getLogger(__name__)

CRL_INTERVAL_SECONDS = 15 * 60.0
EXPIRY_INTERVAL_SECONDS = 3600.0
PURGE_INTERVAL_SECONDS = 24 * 3600.0
# How often the backup task looks whether a backup is due (backup.interval_hours, hot).
BACKUP_CHECK_INTERVAL_SECONDS = 15 * 60.0
CLEANUP_INTERVAL_SECONDS = 24 * 3600.0
CA_EXPIRY_INTERVAL_SECONDS = 24 * 3600.0  # at most one line a day (and one per start)
PARENT_CHECK_INTERVAL_SECONDS = 24 * 3600.0
# Shortly after start-up: the listeners of a whole hierarchy restarting together come up first.
PARENT_CHECK_FIRST_DELAY_SECONDS = 60.0


def backup_task(database_url: str, *, interval: float | None = None) -> PeriodicTask:
    """Every 15 minutes (and at start-up): automatic backup when due, then rotation (ADR-0023)."""

    async def back_up() -> None:
        await periodic_backup(database_url)

    return PeriodicTask("backup", back_up, interval=interval or BACKUP_CHECK_INTERVAL_SECONDS)


async def log_ca_expiry() -> None:
    """One log line when the CA certificate is near its end or past it (lot 7c)."""
    expiry = await AuthorityService.expiry()
    message = expiry.message() if expiry is not None else None
    if expiry is None or message is None:
        return
    if expiry.state == "expired":
        log.error(message)
    else:
        log.warning(message)


def ca_expiry_task(*, interval: float | None = None) -> PeriodicTask:
    """Every day (and at start-up): the expiry of the CA certificate in the logs."""
    return PeriodicTask("ca_expiry", log_ca_expiry, interval=interval or CA_EXPIRY_INTERVAL_SECONDS)


def cleanup_task(*, interval: float | None = None) -> PeriodicTask:
    """Every day (and at start-up): retention rules of the database (ADR-0023)."""

    async def clean() -> None:
        await cleanup()

    return PeriodicTask("cleanup", clean, interval=interval or CLEANUP_INTERVAL_SECONDS)


def crl_task(keystore: KeyStore, *, interval: float | None = None) -> PeriodicTask:
    """Every 15 minutes (and at start-up): CRLs of the local CAs kept fresh."""
    service = CrlService(keystore)
    return PeriodicTask("crl", service.refresh_all, interval=interval or CRL_INTERVAL_SECONDS)


def expiry_task(*, interval: float | None = None) -> PeriodicTask:
    """Every hour (and at start-up): ``valid`` certificates past notAfter become ``expired``."""
    return PeriodicTask(
        "expiry", MaintenanceService.expire, interval=interval or EXPIRY_INTERVAL_SECONDS
    )


def purge_task(*, interval: float | None = None) -> PeriodicTask:
    """Every day (and at start-up): replaced and expired HTTPS certificates and keys deleted."""
    return PeriodicTask(
        "purge",
        MaintenanceService.purge_service_tls,
        interval=interval or PURGE_INTERVAL_SECONDS,
    )


def parent_check_task(
    *, interval: float | None = None, first_delay: float | None = None
) -> PeriodicTask:
    """Every day: a subordinate CA asks the OCSP of its parent about its own certificate."""
    service = ParentCheckService()

    async def check() -> None:
        if await service.is_subordinate():
            await service.check()

    return PeriodicTask(
        "parent_check",
        check,
        interval=interval or PARENT_CHECK_INTERVAL_SECONDS,
        first_delay=(PARENT_CHECK_FIRST_DELAY_SECONDS if first_delay is None else first_delay),
    )


SCEP_RA_INTERVAL_SECONDS = 24 * 3600.0


def scep_ra_task(keystore: KeyStore, *, interval: float | None = None) -> PeriodicTask:
    """Every day, at start-up, and when a scep setting changes: the SCEP RA certificate."""
    manager = ScepRaManager(keystore)
    return PeriodicTask("scep_ra", manager.ensure, interval=interval or SCEP_RA_INTERVAL_SECONDS)


ACME_INTERVAL_SECONDS = 30.0


def acme_task(validation: AcmeValidation, *, interval: float | None = None) -> PeriodicTask:
    """Every 30 seconds (and at start-up): ACME validations due resumed (after a restart too),
    expired nonces deleted."""

    async def run() -> None:
        await validation.resume()
        await NonceService.purge()

    return PeriodicTask("acme", run, interval=interval or ACME_INTERVAL_SECONDS)


RATE_LIMIT_PURGE_INTERVAL_SECONDS = 60.0


def rate_limit_task(limiter: RateLimiter, *, interval: float | None = None) -> PeriodicTask:
    """Every minute: idle rate-limit entries and stale memory lockouts dropped (ADR-0021)."""

    async def purge() -> None:
        limiter.purge()

    return PeriodicTask("ratelimit", purge, interval=interval or RATE_LIMIT_PURGE_INTERVAL_SECONDS)
