"""FastAPI application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from tortoise.contrib.fastapi import RegisterTortoise

from h42pki import __version__
from h42pki.api import acme, admin, est, federation, health, ocsp, public, scep
from h42pki.api.body_limit import BodyLimitMiddleware
from h42pki.api.est import EstError, est_error_handler
from h42pki.api.listener import ListenerRoutesMiddleware
from h42pki.api.problems import exception_handlers, install_problem_schemas
from h42pki.api.scep import ScepHttpError, scep_error_handler
from h42pki.config import Settings, get_settings
from h42pki.core.acme.errors import AcmeError
from h42pki.db import ensure_sqlite_directory, tortoise_config
from h42pki.keystore import KEY_OPERATIONS_REQUIREMENT
from h42pki.services.acme.validation import AcmeValidation
from h42pki.services.database import Purpose, prepare_schema
from h42pki.services.ocsp import OcspCache
from h42pki.services.profiles import ProfileService
from h42pki.services.rate_limit import RateLimiter


def create_app(settings: Settings | None = None, *, manage_database: bool = True) -> FastAPI:
    """Build the application; ``settings`` defaults to :func:`get_settings`.

    ``manage_database``: the lifespan opens the database (tests, direct ASGI use). The launcher
    passes False: it opens the database itself and runs Uvicorn without lifespan, since two
    listeners would otherwise run it twice (ADR-0012).
    """
    app_settings = settings if settings is not None else get_settings()
    if app_settings.ca_passphrase is None:
        # Unchanged behaviour: the API generates and uses keys, it does not start without it.
        raise RuntimeError(f"cannot start the server: {KEY_OPERATIONS_REQUIREMENT}")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if not manage_database:
            yield
            return
        ensure_sqlite_directory(app_settings.database_url)
        # Tests build their in-memory schema from the models (fast); the migrations are checked
        # to give the same schema (tests/integration/test_migrations.py). Anything else migrates.
        testing = app_settings.environment == "test"
        async with RegisterTortoise(
            app, config=tortoise_config(app_settings), generate_schemas=testing
        ):
            if not testing:
                await prepare_schema(app_settings, Purpose.SERVE, actor="system")
            await ProfileService().sync_builtin()
            yield

    app = FastAPI(
        title="h42-pki",
        version=__version__,
        lifespan=lifespan,
        exception_handlers={
            **exception_handlers(),
            EstError: est_error_handler,
            ScepHttpError: scep_error_handler,
            AcmeError: acme.acme_error_handler,
        },
    )
    app.state.settings = app_settings
    app.state.launcher = None  # LauncherStatus, set by the launcher
    # Answers without nonce, signed by the CA key; a revocation here drops its entries.
    app.state.ocsp_cache = OcspCache()
    app.state.revocation_listener = app.state.ocsp_cache.invalidate
    # Background validations of ACME challenges (checker replaced by the tests).
    # Rate limits and lockouts of unknown identifiers, in memory (ADR-0021).
    app.state.rate_limiter = RateLimiter()
    app.state.acme_validation = AcmeValidation(limiter=app.state.rate_limiter)
    # Public routes only on the HTTP listener, everything on HTTPS (ADR-0012).
    app.add_middleware(ListenerRoutesMiddleware)
    # Request bodies bounded before they are read (ADR-0021); outermost, so it runs first.
    app.add_middleware(BodyLimitMiddleware)
    app.state.settings_watcher = None  # SettingsWatcher, set by the launcher
    app.include_router(health.router)
    app.include_router(admin.router)
    app.include_router(federation.router)
    app.include_router(public.router)
    app.include_router(ocsp.router)
    app.include_router(est.router)
    app.include_router(scep.router)
    app.include_router(acme.router)
    install_problem_schemas(app)
    return app
