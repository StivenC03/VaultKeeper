"""Repositories of the auth feature (Repository pattern over SQLAlchemy)."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from vaultkeeper.auth.data.models import RecoveryCodeRow, SessionRow, UserRow
from vaultkeeper.core.crypto.envelope import WrappedKey
from vaultkeeper.core.db import SessionFactory
from vaultkeeper.core.security.sessions import SessionInfo

Clock = Callable[[], datetime]


def utc(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes: treat them as UTC."""
    if value is None or value.tzinfo is not None:
        return value
    return value.replace(tzinfo=UTC)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class UserRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def get(self, user_id: UUID) -> UserRow | None:
        return self._db.get(UserRow, user_id)

    def by_username(self, username: str) -> UserRow | None:
        return self._db.scalar(select(UserRow).where(UserRow.username == username.lower()))

    def add(self, user: UserRow) -> UserRow:
        self._db.add(user)
        self._db.flush()
        return user

    def username_of(self, user_id: UUID) -> str | None:
        return self._db.scalar(select(UserRow.username).where(UserRow.id == user_id))


class SqlWrappedKeyStore:
    """Implements core.crypto.envelope.WrappedKeyStore on the users table."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get_wrapped(self, user_id: UUID) -> WrappedKey | None:
        row = self._db.execute(
            select(UserRow.dek_kek_version, UserRow.dek_wrapped).where(UserRow.id == user_id)
        ).one_or_none()
        if row is None or row.dek_wrapped is None or row.dek_kek_version is None:
            return None
        return WrappedKey(row.dek_kek_version, row.dek_wrapped)

    def set_wrapped(self, user_id: UUID, key: WrappedKey) -> None:
        self._db.execute(
            update(UserRow)
            .where(UserRow.id == user_id)
            .values(dek_wrapped=key.wrapped, dek_kek_version=key.kek_version)
        )

    def users_with_keys(self) -> Iterable[UUID]:
        return self._db.scalars(select(UserRow.id).where(UserRow.dek_wrapped.is_not(None))).all()

    def version_counts(self) -> dict[int, int]:
        """How many data keys are wrapped by each KEK version (for the operator)."""
        rows = self._db.execute(
            select(UserRow.dek_kek_version, func.count())
            .where(UserRow.dek_wrapped.is_not(None))
            .group_by(UserRow.dek_kek_version)
        )
        return {version: count for version, count in rows}


class SessionRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def create(
        self,
        user_id: UUID,
        token: str,
        *,
        now: datetime,
        lifetime: timedelta,
        second_factor_ok: bool,
        ip: str,
        user_agent: str,
        reauthenticated_at: datetime | None = None,
    ) -> SessionRow:
        row = SessionRow(
            user_id=user_id,
            token_hash=hash_token(token),
            second_factor_ok=second_factor_ok,
            created_at=now,
            last_seen_at=now,
            expires_at=now + lifetime,
            reauthenticated_at=reauthenticated_at,
            ip=ip[:64],
            user_agent=user_agent[:256],
        )
        self._db.add(row)
        self._db.flush()
        return row

    def get(self, session_id: UUID) -> SessionRow | None:
        return self._db.get(SessionRow, session_id)

    def delete(self, session_id: UUID) -> None:
        self._db.execute(delete(SessionRow).where(SessionRow.id == session_id))

    def delete_for_user(self, user_id: UUID, keep: UUID | None = None) -> int:
        stmt = delete(SessionRow).where(SessionRow.user_id == user_id)
        if keep is not None:
            stmt = stmt.where(SessionRow.id != keep)
        return self._db.execute(stmt).rowcount or 0

    def list_for_user(self, user_id: UUID) -> list[SessionRow]:
        return list(
            self._db.scalars(
                select(SessionRow)
                .where(SessionRow.user_id == user_id)
                .order_by(SessionRow.last_seen_at.desc())
            )
        )


class RecoveryCodeRepository:
    def __init__(self, db: Session) -> None:
        self._db = db

    def replace_all(self, user_id: UUID, code_hashes: Iterable[str]) -> None:
        self._db.execute(delete(RecoveryCodeRow).where(RecoveryCodeRow.user_id == user_id))
        self._db.add_all(RecoveryCodeRow(user_id=user_id, code_hash=h) for h in code_hashes)
        self._db.flush()

    def find_unused(self, user_id: UUID, code_hash: str) -> RecoveryCodeRow | None:
        return self._db.scalar(
            select(RecoveryCodeRow).where(
                RecoveryCodeRow.user_id == user_id,
                RecoveryCodeRow.code_hash == code_hash,
                RecoveryCodeRow.used_at.is_(None),
            )
        )

    def count_unused(self, user_id: UUID) -> int:
        return (
            self._db.scalar(
                select(func.count())
                .select_from(RecoveryCodeRow)
                .where(RecoveryCodeRow.user_id == user_id, RecoveryCodeRow.used_at.is_(None))
            )
            or 0
        )


class SqlSessionStore:
    """Implements core.security.sessions.SessionStore for the SessionHandler.

    Uses its own short transaction: loading a session refreshes its idle timer
    even when the request is later stopped by another handler.
    """

    def __init__(
        self,
        session_factory: SessionFactory,
        idle_timeout: timedelta,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._session_factory = session_factory
        self._idle = idle_timeout
        self._clock = clock

    def load(self, token: str) -> SessionInfo | None:
        now = self._clock()
        with self._session_factory.begin() as db:
            row = db.execute(
                select(SessionRow, UserRow.username, UserRow.totp_enrolled)
                .join(UserRow, UserRow.id == SessionRow.user_id)
                .where(SessionRow.token_hash == hash_token(token))
            ).one_or_none()
            if row is None:
                return None
            session, username, totp_enrolled = row
            last_seen, expires = utc(session.last_seen_at), utc(session.expires_at)
            if (
                last_seen is None
                or expires is None
                or now >= expires
                or now - last_seen > self._idle
            ):
                db.delete(session)  # expired: remove it
                return None
            session.last_seen_at = now
            return SessionInfo(
                session_id=session.id,
                user_id=session.user_id,
                username=username,
                second_factor_ok=session.second_factor_ok,
                totp_enrolled=totp_enrolled,
                created_at=utc(session.created_at) or now,
                last_seen_at=now,
                reauthenticated_at=utc(session.reauthenticated_at),
            )
