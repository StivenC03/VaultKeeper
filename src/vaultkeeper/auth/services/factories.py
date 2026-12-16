"""Builds the auth services for each request (Dependency Injection).

Part of the public interface of the auth feature: the account feature uses
these factories too, without touching the internals of auth (module view, rule iii).
"""

from __future__ import annotations

from datetime import timedelta

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from vaultkeeper.auth.services import AuthService, SessionSettings, TwoFactorService
from vaultkeeper.core.config import Settings
from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.crypto.keys import derive_key
from vaultkeeper.core.crypto.wiring import get_key_manager
from vaultkeeper.core.db import get_db
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.wiring import get_event_bus


def get_auth_service(
    request: Request,
    db: Session = Depends(get_db),
    bus: SecurityEventBus = Depends(get_event_bus),
) -> AuthService:
    settings: Settings = request.app.state.settings
    session_settings = SessionSettings(
        absolute_lifetime=timedelta(hours=settings.session_absolute_hours),
        idle_timeout=timedelta(minutes=settings.session_idle_minutes),
        fingerprint_key=derive_key(settings.secrets.pepper, "vaultkeeper/failed-password/v1"),
    )
    return AuthService(db, request.app.state.password_hasher, bus, session_settings)


def get_two_factor_service(
    request: Request,
    db: Session = Depends(get_db),
    bus: SecurityEventBus = Depends(get_event_bus),
    keys: KeyManager = Depends(get_key_manager),
) -> TwoFactorService:
    settings: Settings = request.app.state.settings
    recovery_key = derive_key(settings.secrets.pepper, "vaultkeeper/recovery-codes/v1")
    return TwoFactorService(db, request.app.state.totp_verifier, keys, bus, recovery_key)
