"""Use cases of the audit feature: the user's security log and log verification."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session

from vaultkeeper.audit.data.repositories import AuditRepository, NotificationRepository
from vaultkeeper.audit.domain.chain import GENESIS, RecordContent, VerificationResult, chain_mac
from vaultkeeper.core.db import as_utc

PAGE_SIZE = 50

#: Human-readable descriptions of the events shown to the user (FR-06).
DESCRIPTIONS = {
    "UserRegistered": "Account created",
    "LoginSucceeded": "Successful login",
    "LoginFailed": "Failed login",
    "AccountLocked": "Account temporarily locked",
    "LoggedOut": "Logged out",
    "TwoFactorEnrolled": "Two-factor authentication activated",
    "RecoveryCodeUsed": "Recovery code used",
    "MasterPasswordChanged": "Master password changed",
    "SessionRevoked": "Session revoked",
    "EntryViewed": "Vault entry viewed",
    "EntryCreated": "Vault entry created",
    "EntryUpdated": "Vault entry updated",
    "EntryDeleted": "Vault entry deleted",
    "AccessDenied": "Access denied",
    "KeyRotated": "Encryption key rotated",
}

WARNING_EVENTS = {"LoginFailed", "AccountLocked", "AccessDenied", "RecoveryCodeUsed"}


@dataclass(frozen=True)
class LogLine:
    occurred_at: datetime
    event: str
    description: str
    ip: str
    user_agent: str
    details: dict[str, str]
    warning: bool


@dataclass(frozen=True)
class LogPage:
    lines: list[LogLine]
    page: int
    pages: int


@dataclass(frozen=True)
class Notification:
    created_at: datetime
    level: str
    message: str


class AuditService:
    def __init__(
        self,
        db: Session,
        mac_key: bytes,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._db = db
        self._records = AuditRepository(db)
        self._notifications = NotificationRepository(db)
        self._key = mac_key
        self._clock = clock

    def security_log(self, user_id: UUID, page: int = 1) -> LogPage:
        total = self._records.count_for_user(user_id)
        pages = max(1, -(-total // PAGE_SIZE))
        page = min(max(page, 1), pages)
        rows = self._records.for_user(user_id, PAGE_SIZE, (page - 1) * PAGE_SIZE)
        lines = []
        for row in rows:
            details = json.loads(row.details or "{}")
            details.pop("username", None)  # the user knows their own name
            lines.append(
                LogLine(
                    occurred_at=as_utc(row.occurred_at) or row.occurred_at,
                    event=row.event,
                    description=DESCRIPTIONS.get(row.event, row.event),
                    ip=row.ip,
                    user_agent=row.user_agent,
                    details=details,
                    warning=row.event in WARNING_EVENTS,
                )
            )
        return LogPage(lines, page, pages)

    def unread_notifications(self, user_id: UUID) -> list[Notification]:
        return [
            Notification(as_utc(n.created_at) or n.created_at, n.level, n.message)
            for n in self._notifications.unread(user_id)
        ]

    def dismiss_notifications(self, user_id: UUID) -> None:
        self._notifications.mark_all_read(user_id, self._clock())
        self._db.commit()

    def verify_chain(self) -> VerificationResult:
        """Operator use case (FR-12): recompute every MAC from the first record."""
        previous = GENESIS
        count = 0
        for count, row in enumerate(self._records.all_in_order(), start=1):
            content = RecordContent(
                occurred_at=row.occurred_at,
                event=row.event,
                user_id=row.user_id,
                ip=row.ip,
                user_agent=row.user_agent,
                details=row.details,
            )
            expected = chain_mac(self._key, previous, content)
            if expected != row.mac:
                return VerificationResult(count, first_broken_index=count, first_broken_id=row.id)
            previous = row.mac
        return VerificationResult(count)
