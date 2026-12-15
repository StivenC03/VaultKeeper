"""Repositories of the audit feature."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime
from uuid import UUID

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from vaultkeeper.audit.data.models import AuditRecordRow, FailedLoginRow, NotificationRow

#: Arbitrary constant identifying the advisory lock that serialises appends.
_AUDIT_LOCK_ID = 7_202_612


class AuditRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def lock_for_append(self) -> None:
        """Serialise appends so that concurrent requests cannot fork the chain.

        The PostgreSQL advisory lock is released at the end of the transaction.
        """
        if self._db.get_bind().dialect.name == "postgresql":
            self._db.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": _AUDIT_LOCK_ID})

    def last_mac(self) -> str | None:
        return self._db.scalar(
            select(AuditRecordRow.mac).order_by(AuditRecordRow.id.desc()).limit(1)
        )

    def append(self, record: AuditRecordRow) -> AuditRecordRow:
        self._db.add(record)
        self._db.flush()
        return record

    def all_in_order(self, batch: int = 1000) -> Iterator[AuditRecordRow]:
        last_id = 0
        while True:
            rows = list(
                self._db.scalars(
                    select(AuditRecordRow)
                    .where(AuditRecordRow.id > last_id)
                    .order_by(AuditRecordRow.id)
                    .limit(batch)
                )
            )
            if not rows:
                return
            yield from rows
            last_id = rows[-1].id

    def for_user(self, user_id: UUID, limit: int, offset: int = 0) -> list[AuditRecordRow]:
        return list(
            self._db.scalars(
                select(AuditRecordRow)
                .where(AuditRecordRow.user_id == user_id)
                .order_by(AuditRecordRow.id.desc())
                .limit(limit)
                .offset(offset)
            )
        )

    def count_for_user(self, user_id: UUID) -> int:
        stmt = (
            select(func.count())
            .select_from(AuditRecordRow)
            .where(AuditRecordRow.user_id == user_id)
        )
        return self._db.scalar(stmt) or 0

    def count_events_since(self, user_id: UUID, event: str, since: datetime) -> int:
        stmt = (
            select(func.count())
            .select_from(AuditRecordRow)
            .where(
                AuditRecordRow.user_id == user_id,
                AuditRecordRow.event == event,
                AuditRecordRow.occurred_at >= since,
            )
        )
        return self._db.scalar(stmt) or 0


class FailedLoginRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def add(self, user_id: UUID | None, ip: str, fingerprint: str, when: datetime) -> None:
        self._db.add(
            FailedLoginRow(user_id=user_id, ip=ip, fingerprint=fingerprint, occurred_at=when)
        )
        self._db.flush()

    def distinct_failures(self, user_id: UUID, since: datetime) -> int:
        stmt = select(func.count(func.distinct(FailedLoginRow.fingerprint))).where(
            FailedLoginRow.user_id == user_id, FailedLoginRow.occurred_at >= since
        )
        return self._db.scalar(stmt) or 0

    def clear_user(self, user_id: UUID) -> None:
        self._db.execute(delete(FailedLoginRow).where(FailedLoginRow.user_id == user_id))

    def prune(self, before: datetime) -> None:
        self._db.execute(delete(FailedLoginRow).where(FailedLoginRow.occurred_at < before))


class NotificationRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def add(self, user_id: UUID, message: str, level: str, when: datetime) -> None:
        self._db.add(
            NotificationRow(user_id=user_id, message=message, level=level, created_at=when)
        )
        self._db.flush()

    def unread(self, user_id: UUID) -> list[NotificationRow]:
        return list(
            self._db.scalars(
                select(NotificationRow)
                .where(NotificationRow.user_id == user_id, NotificationRow.read_at.is_(None))
                .order_by(NotificationRow.created_at.desc())
            )
        )

    def mark_all_read(self, user_id: UUID, when: datetime) -> None:
        self._db.execute(
            update(NotificationRow)
            .where(NotificationRow.user_id == user_id, NotificationRow.read_at.is_(None))
            .values(read_at=when)
        )
