"""`h42pki maintenance run`: the housekeeping of the scheduled tasks, now (ADR-0023)."""

import typer

from h42pki.cli._runtime import run
from h42pki.config import Settings
from h42pki.services.cleanup import cleanup
from h42pki.services.maintenance import MaintenanceService

app = typer.Typer(help="Housekeeping of the database.", no_args_is_help=True)


@app.command("run")
def run_now() -> None:
    """Expired certificates, purge of replaced internal keys, retention rules; prints a summary.

    The server does the same by itself (hourly and daily tasks). No passphrase needed.
    """

    async def operation(settings: Settings) -> dict[str, int]:
        expired = await MaintenanceService.expire()
        purged = await MaintenanceService.purge_service_tls()
        counts = {
            "certificates_expired": expired,
            "internal_certificates_purged": len(purged.certificates),
        }
        counts.update(await cleanup())
        return counts

    for name, count in run(operation).items():
        typer.echo(f"{name}: {count}")
