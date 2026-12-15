"""Tables of the audit feature: audit log, failed logins, notifications."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import BigInteger, DateTime, Index, Integer, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from vaultkeeper.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class AuditRecordRow(Base):
    """Append-only, hash-chained security log (ADR-0006).

    ``mac`` = HMAC(audit key, previous mac || canonical record). The application
    role can only INSERT and SELECT on this table (see migration 0003).
    No foreign key on user_id: records must outlive accounts and never be updated.
    """

    __tablename__ = "audit_records"

    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    event: Mapped[str] = mapped_column(String(64), nullable=False)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    #: Event-specific details as canonical JSON (never secrets).
    details: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    mac: Mapped[str] = mapped_column(String(64), nullable=False)

    __table_args__ = (Index("ix_audit_records_user_id_id", "user_id", "id"),)


class FailedLoginRow(Base):
    """Recent authentication failures, used by the lockout policy."""

    __tablename__ = "failed_logins"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True, index=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    #: Keyed fingerprint of the wrong password: the same password counts once.
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class NotificationRow(Base):
    """In-app security notification (FR-11)."""

    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    level: Mapped[str] = mapped_column(String(16), nullable=False, default="info")
    message: Mapped[str] = mapped_column(String(300), nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
