"""``h42pki serve``: open the database, configure logging, run the launcher until a signal."""

import asyncio
import logging
import signal
from contextlib import suppress

from tortoise import Tortoise

from h42pki.config import Settings
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.errors import ServerRunning
from h42pki.keystore import get_keystore
from h42pki.logs import configure_logging
from h42pki.main import create_app
from h42pki.server.launcher import Launcher
from h42pki.server.lock import SERVING_MESSAGE, lock_for
from h42pki.services.authority import AuthorityService
from h42pki.services.database import Purpose, prepare_schema
from h42pki.services.passphrase import check_passphrase
from h42pki.services.profiles import ProfileService
from h42pki.services.settings import SettingsService, check_lab_mode

log = logging.getLogger(__name__)

# Audit actor of what the server does by itself (migration at start-up).
SYSTEM_ACTOR = "system"


def install_signal_handlers(stop: asyncio.Event) -> None:
    """SIGINT / SIGTERM set ``stop`` (loop handlers on POSIX, signal.signal on Windows)."""
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:  # Windows
            signal.signal(sig, lambda *_: loop.call_soon_threadsafe(stop.set))


async def open_database(settings: Settings) -> None:
    """Schema migrated after a backup if needed (ADR-0023), then the built-in profiles."""
    ensure_sqlite_directory(settings.database_url)
    await Tortoise.init(config=tortoise_config(settings))
    prepared = await prepare_schema(settings, Purpose.SERVE, actor=SYSTEM_ACTOR)
    if prepared.applied:
        log.info(
            "database schema migrated to %s (%s)",
            prepared.applied[-1],
            f"backup {prepared.backup}" if prepared.backup else "new database",
        )
    await ProfileService().sync_builtin()


async def run_server(settings: Settings, stop: asyncio.Event | None = None) -> None:
    """Run the launcher until ``stop`` is set (by a signal when not given)."""
    stop = stop or asyncio.Event()
    install_signal_handlers(stop)
    # Defaults until the settings can be read: the migration at start-up is logged.
    configure_logging("text", "info")
    # One server per database, and restore / passphrase change refused while it runs (ADR-0023).
    lock = lock_for(settings.database_url)
    if lock is not None and not lock.acquire():
        raise ServerRunning(SERVING_MESSAGE.format(path=lock.path))
    try:
        await open_database(settings)
        # A CA with CRL or OCSP must serve them (ADR-0017): refused before anything starts.
        await AuthorityService.check_serving(idle=settings.idle)
        # ACME lab mode (no validation) never runs in production (ADR-0020).
        await check_lab_mode()
        # A wrong passphrase stops here, before any heartbeat (B66, ADR-0023).
        keystore = get_keystore(settings)
        await check_passphrase(keystore)
        runtime = await SettingsService().effective()
        configure_logging(runtime.logging.format, runtime.logging.level)
        app = create_app(settings, manage_database=False)
        launcher = Launcher(settings, app, keystore)
        await launcher.run(stop)
    finally:
        with suppress(Exception):
            await Tortoise.close_connections()
        if lock is not None:
            lock.release()
