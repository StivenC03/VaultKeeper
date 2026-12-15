"""Subscribers of the security event bus (Observer pattern).

Each one is bound to the database session of the request, so its writes join
the transaction of the action that published the event (ADR-0006).
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from typing import ClassVar
from uuid import UUID

from vaultkeeper.audit.data.models import AuditRecordRow
from vaultkeeper.audit.data.repositories import (
    AuditRepository,
    FailedLoginRepository,
    NotificationRepository,
)
from vaultkeeper.audit.domain.chain import GENESIS, RecordContent, canonical_details, chain_mac
from vaultkeeper.audit.domain.lockout import LockoutRules
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import (
    AccountLocked,
    LoginFailed,
    LoginSucceeded,
    MasterPasswordChanged,
    RecoveryCodeUsed,
    SecurityEvent,
    SessionRevoked,
    TwoFactorEnrolled,
)

Clock = Callable[[], datetime]
#: Locks an account until the given time (provided by the auth feature).
LockAccount = Callable[[UUID, datetime], None]


def _now() -> datetime:
    return datetime.now(UTC)


class AuditLogger:
    """Writes a hash-chained record for every security event."""

    def __init__(self, records: AuditRepository, mac_key: bytes) -> None:
        self._records = records
        self._key = mac_key

    def on_event(self, event: SecurityEvent) -> None:
        content = RecordContent(
            occurred_at=event.occurred_at,
            event=event.name,
            user_id=event.user_id,
            ip=event.ip[:64],
            user_agent=event.user_agent[:256],
            details=canonical_details(event.details()),
        )
        self._records.lock_for_append()
        previous = self._records.last_mac() or GENESIS
        self._records.append(
            AuditRecordRow(
                occurred_at=content.occurred_at,
                event=content.event,
                user_id=content.user_id,
                ip=content.ip,
                user_agent=content.user_agent,
                details=content.details,
                mac=chain_mac(self._key, previous, content),
            )
        )


class LockoutPolicy:
    """Counts failures per account and locks it temporarily (QAS-2)."""

    def __init__(
        self,
        failures: FailedLoginRepository,
        records: AuditRepository,
        bus: SecurityEventBus,
        lock_account: LockAccount,
        rules: LockoutRules | None = None,
        clock: Clock = _now,
    ) -> None:
        self._failures = failures
        self._records = records
        self._bus = bus
        self._lock_account = lock_account
        self._rules = rules or LockoutRules()
        self._clock = clock

    def on_event(self, event: SecurityEvent) -> None:
        if isinstance(event, LoginSucceeded) and event.user_id is not None:
            self._failures.clear_user(event.user_id)
        elif isinstance(event, LoginFailed):
            self._on_failure(event)

    def _on_failure(self, event: LoginFailed) -> None:
        now = self._clock()
        # The same wrong password counts once; any other failure (TOTP, recovery
        # code) always counts.
        fingerprint = event.password_fingerprint or secrets.token_hex(16)
        self._failures.add(event.user_id, event.ip[:64], fingerprint, now)
        self._failures.prune(now - self._rules.history)
        if event.user_id is None or event.reason == "account locked":
            return
        if self._failures.distinct_failures(event.user_id, now - self._rules.window) < (
            self._rules.max_failures
        ):
            return
        previous = self._records.count_events_since(
            event.user_id, "AccountLocked", now - self._rules.history
        )
        until = now + self._rules.lock_duration(previous)
        self._lock_account(event.user_id, until)
        self._failures.clear_user(event.user_id)
        self._bus.publish(
            AccountLocked(
                user_id=event.user_id, until=until, ip=event.ip, user_agent=event.user_agent
            )
        )


class LoginNotifier:
    """Creates in-app notifications for the events the owner must know about (FR-11)."""

    MESSAGES: ClassVar[dict[type[SecurityEvent], tuple[str, str]]] = {
        LoginSucceeded: ("info", "New login from {ip}."),
        AccountLocked: (
            "warning",
            "Your account was locked until {until} UTC after too many failed attempts.",
        ),
        RecoveryCodeUsed: (
            "warning",
            "A recovery code was used. {remaining} codes left. "
            "If it was not you, change your master password.",
        ),
        TwoFactorEnrolled: ("info", "Two-factor authentication was activated."),
        MasterPasswordChanged: ("info", "Your master password was changed."),
        SessionRevoked: ("info", "A session was revoked."),
    }

    def __init__(self, notifications: NotificationRepository, clock: Clock = _now) -> None:
        self._notifications = notifications
        self._clock = clock

    def on_event(self, event: SecurityEvent) -> None:
        template = self.MESSAGES.get(type(event))
        if template is None or event.user_id is None:
            return
        level, text = template
        values = {"ip": event.ip or "an unknown address", **event.details()}
        if "until" in values:
            values["until"] = values["until"][:16].replace("T", " ")
        self._notifications.add(event.user_id, text.format(**values), level, self._clock())

    @classmethod
    def event_types(cls) -> tuple[type[SecurityEvent], ...]:
        return tuple(cls.MESSAGES)
