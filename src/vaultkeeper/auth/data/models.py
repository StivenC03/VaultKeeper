"""Tables of the auth feature: users, sessions, recovery codes."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, LargeBinary, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from vaultkeeper.core.db import Base


def utcnow() -> datetime:
    return datetime.now(UTC)


class UserRow(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    #: Always stored in lower case, so that "Alice" and "alice" are the same account.
    username: Mapped[str] = mapped_column(String(32), unique=True, nullable=False)
    #: Argon2id(HMAC_pepper(password)) in PHC string format.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    #: TOTP seed encrypted with the user's DEK (it cannot be hashed).
    totp_seed_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    totp_enrolled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: Last accepted TOTP time step: a code cannot be used twice.
    totp_last_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Set when a recovery code replaced the TOTP: only the session that used the
    #: code may enrol a new authenticator (no single-factor path, QAS-4).
    recovery_pending: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    #: Per-user data-encryption key, wrapped by the KEK of version dek_kek_version.
    dek_wrapped: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    dek_kek_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    #: Temporary lockout after repeated failures (set by the lockout policy).
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    password_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )


class SessionRow(Base):
    __tablename__ = "sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    #: SHA-256 of the cookie token: a database dump does not reveal live sessions.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    second_factor_ok: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utcnow
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    reauthenticated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    #: This session proved possession of a recovery code (may re-enrol the TOTP).
    recovered: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(256), nullable=False, default="")


class RecoveryCodeRow(Base):
    __tablename__ = "recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    #: Keyed hash of the code; the code itself is shown to the user only once.
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
