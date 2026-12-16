"""Composition root of VaultKeeper.

It creates the FastAPI application, builds the security chain of every route
group (Builder), registers the routers of the features and wires the
dependencies (Dependency Injection). It is the only module allowed to know
every feature.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from functools import partial
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from vaultkeeper.account.web import routes as account_routes
from vaultkeeper.audit.data.repositories import (
    AuditRepository,
    FailedLoginRepository,
    NotificationRepository,
)
from vaultkeeper.audit.services import AuditLogger, LockoutPolicy, LoginNotifier
from vaultkeeper.audit.web import routes as audit_routes
from vaultkeeper.auth.data.repositories import SqlSessionStore, SqlWrappedKeyStore
from vaultkeeper.auth.services import AccountLocker
from vaultkeeper.auth.web import routes as auth_routes
from vaultkeeper.core.config import Settings
from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.crypto.hashing import Argon2idHasher
from vaultkeeper.core.crypto.totp import PyOtpVerifier
from vaultkeeper.core.db import make_engine, make_session_factory
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import LoginFailed, LoginSucceeded, SecurityEvent
from vaultkeeper.core.events.wiring import SubscriberFactory
from vaultkeeper.core.security.builder import ChainConfig, HandlerFactory, SecurityChainBuilder
from vaultkeeper.core.security.csrf import CsrfProtector
from vaultkeeper.core.security.handlers import (
    AuthorizationHandler,
    CsrfHandler,
    RateLimitHandler,
    SessionHandler,
    TwoFactorHandler,
)
from vaultkeeper.core.security.headers import security_middleware
from vaultkeeper.core.security.pipeline import (
    LOGIN,
    PROTECTED,
    PUBLIC,
    SECOND_FACTOR,
    STEP_UP,
    SecurityStop,
)
from vaultkeeper.core.security.ratelimit import RateLimiter, SqlRateLimiter
from vaultkeeper.core.security.sessions import SessionStore
from vaultkeeper.core.web import public
from vaultkeeper.core.web.templating import render
from vaultkeeper.generator.web import routes as generator_routes
from vaultkeeper.vault.web import routes as vault_routes

log = logging.getLogger("vaultkeeper")

STATIC_DIR = Path(__file__).resolve().parent / "static"

# ----------------------------------------------------------------------------
# Order of the security checks for every route group, from the cheapest to the
# most expensive (AD, Section 5.4). Changing the pipeline means changing only
# this table: handlers do not know each other (QAS-6).
# ----------------------------------------------------------------------------
CHAIN_CONFIG: ChainConfig = {
    PUBLIC: [
        ("rate_limit", {"bucket": "public", "limit": 120}),
    ],
    LOGIN: [
        ("rate_limit", {"bucket": "login", "limit": 30}),
        ("session", {"required": False}),
        ("csrf", {}),
    ],
    SECOND_FACTOR: [
        ("rate_limit", {"bucket": "login", "limit": 30}),
        ("session", {"required": True}),
        ("csrf", {}),
    ],
    PROTECTED: [
        ("rate_limit", {"bucket": "app", "limit": 300}),
        ("session", {"required": True}),
        ("csrf", {}),
        ("two_factor", {}),
        ("authorization", {}),
    ],
    STEP_UP: [
        ("rate_limit", {"bucket": "app", "limit": 300}),
        ("session", {"required": True}),
        ("csrf", {}),
        ("two_factor", {"step_up": True}),
        ("authorization", {}),
    ],
}


def handler_registry(
    limiter: RateLimiter, sessions: SessionStore, csrf: CsrfProtector
) -> dict[str, HandlerFactory]:
    """Handler names usable in CHAIN_CONFIG, bound to their collaborators."""
    return {
        "rate_limit": partial(RateLimitHandler, limiter),
        "session": partial(SessionHandler, sessions),
        "csrf": partial(CsrfHandler, csrf),
        "two_factor": TwoFactorHandler,
        "authorization": AuthorizationHandler,
    }


def audit_subscribers(audit_mac_key: bytes) -> SubscriberFactory:
    """Subscribes the audit feature on each request's bus (Observer wiring).

    The audit logger is registered first, so it records every event, including
    the AccountLocked published by the lockout policy, in the order they happen.
    """

    def subscribe(db: Session, bus: SecurityEventBus) -> None:
        records = AuditRepository(db)
        bus.subscribe(SecurityEvent, AuditLogger(records, audit_mac_key))
        lockout = LockoutPolicy(FailedLoginRepository(db), records, bus, AccountLocker(db).lock)
        bus.subscribe(LoginFailed, lockout)
        bus.subscribe(LoginSucceeded, lockout)
        notifier = LoginNotifier(NotificationRepository(db))
        for event_type in LoginNotifier.event_types():
            bus.subscribe(event_type, notifier)

    return subscribe


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    engine = make_engine(settings.database_url)
    session_factory = make_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        engine.dispose()

    app = FastAPI(
        title="VaultKeeper",
        lifespan=lifespan,
        docs_url=None,  # no API explorer: the app serves HTML pages only
        redoc_url=None,
        openapi_url=None,
    )

    csrf = CsrfProtector(settings.secrets.pepper)
    limiter = SqlRateLimiter(session_factory)
    sessions: SessionStore = SqlSessionStore(
        session_factory, idle_timeout=timedelta(minutes=settings.session_idle_minutes)
    )
    subscriber_factories: list[SubscriberFactory] = [
        audit_subscribers(settings.secrets.audit_mac_key)
    ]
    kek_ring = settings.secrets.kek_ring

    builder = SecurityChainBuilder(handler_registry(limiter, sessions, csrf), CHAIN_CONFIG)

    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.csrf = csrf
    app.state.security_chains = builder.build_all()
    app.state.subscriber_factories = subscriber_factories
    # Strategies and adapters, chosen here by configuration (defer binding).
    app.state.password_hasher = Argon2idHasher(
        settings.secrets.pepper, max_concurrent=settings.hashing_workers
    )
    app.state.totp_verifier = PyOtpVerifier()
    app.state.key_manager_factory = lambda db: KeyManager(kek_ring, SqlWrappedKeyStore(db))

    app.middleware("http")(security_middleware(csrf, settings.cookie_secure))
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(public.router)
    app.include_router(auth_routes.public)
    app.include_router(auth_routes.second_factor)
    app.include_router(vault_routes.router)
    app.include_router(audit_routes.router)
    app.include_router(generator_routes.router)
    app.include_router(account_routes.router)

    _register_error_handlers(app)
    return app


ERROR_TEXTS = {
    400: ("Bad request", "The request could not be understood."),
    403: ("Request refused", "The request could not be verified. Reload the page and retry."),
    404: ("Page not found", "The page you are looking for does not exist."),
    405: ("Method not allowed", "This page cannot be used in this way."),
    429: ("Too many requests", "You sent too many requests. Wait a minute and try again."),
    500: ("Something went wrong", "An unexpected error occurred. Please try again later."),
}


def error_page(request: Request, status: int) -> Response:
    title, text = ERROR_TEXTS.get(status, ("Error", "The request could not be completed."))
    context = {"status": status, "error_title": title, "error_text": text}
    return render(request, "errors/error.html", context, status)


def _register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(SecurityStop)
    async def on_security_stop(request: Request, exc: SecurityStop) -> Response:
        decision = exc.decision
        if decision.location:
            return RedirectResponse(decision.location, status_code=303)
        return error_page(request, decision.status)

    @app.exception_handler(StarletteHTTPException)
    async def on_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        return error_page(request, exc.status_code)

    @app.exception_handler(Exception)
    async def on_unexpected(request: Request, exc: Exception) -> Response:
        # Log the type only: exception messages might contain user data.
        log.error("unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
        return error_page(request, 500)
