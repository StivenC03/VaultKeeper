"""Authentication use cases: register, log in (first factor), sessions, log out.

Each public method is one use case executed in one transaction (Service Layer):
events published on the bus are written by the subscribers in the same
transaction, which the method commits at the end.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import cache
from uuid import UUID

from sqlalchemy.orm import Session

from vaultkeeper.auth.data.models import UserRow
from vaultkeeper.auth.data.repositories import SessionRepository, UserRepository, utc
from vaultkeeper.auth.domain.policies import (
    PolicyViolation,
    check_master_password,
    check_username,
    normalise_username,
)
from vaultkeeper.core.crypto.hashing import PasswordHasher
from vaultkeeper.core.crypto.keys import hmac_sha256
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import (
    LoggedOut,
    LoginFailed,
    LoginSucceeded,
    MasterPasswordChanged,
    SessionRevoked,
    UserRegistered,
)

GENERIC_LOGIN_ERROR = "Invalid username or password."
LOCKED_ERROR = "Too many failed attempts: the account is temporarily locked. Try again later."


@dataclass(frozen=True)
class SessionSettings:
    absolute_lifetime: timedelta = timedelta(hours=12)
    idle_timeout: timedelta = timedelta(minutes=15)
    #: Key used to fingerprint wrong passwords for the lockout policy.
    fingerprint_key: bytes = b""


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    token: str | None = None
    user_id: UUID | None = None
    totp_enrolled: bool = False
    error: str | None = None


@dataclass(frozen=True)
class AccountSummary:
    username: str
    created_at: datetime
    password_changed_at: datetime
    totp_enrolled: bool


@dataclass(frozen=True)
class SessionView:
    id: UUID
    created_at: datetime
    last_seen_at: datetime
    ip: str
    user_agent: str
    current: bool


@cache
def _dummy_hash(hasher: PasswordHasher) -> str:
    """A real hash of a random password, verified when the username does not exist,
    so that the response time does not reveal which usernames are registered."""
    return hasher.hash(secrets.token_urlsafe(16))


class AuthService:
    def __init__(
        self,
        db: Session,
        hasher: PasswordHasher,
        bus: SecurityEventBus,
        settings: SessionSettings,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._db = db
        self._users = UserRepository(db)
        self._sessions = SessionRepository(db)
        self._hasher = hasher
        self._bus = bus
        self._settings = settings
        self._clock = clock

    # ------------------------------------------------------------ helpers
    @staticmethod
    def new_token() -> str:
        return secrets.token_urlsafe(32)

    def _start_session(
        self,
        user_id: UUID,
        *,
        second_factor_ok: bool,
        ip: str,
        user_agent: str,
        reauthenticated_at: datetime | None = None,
    ) -> str:
        token = self.new_token()
        self._sessions.create(
            user_id,
            token,
            now=self._clock(),
            lifetime=self._settings.absolute_lifetime,
            second_factor_ok=second_factor_ok,
            ip=ip,
            user_agent=user_agent,
            reauthenticated_at=reauthenticated_at,
        )
        return token

    def is_locked(self, user: UserRow) -> bool:
        until = utc(user.locked_until)
        return until is not None and until > self._clock()

    def _fingerprint(self, user_id: UUID | None, password: str) -> str:
        if not self._settings.fingerprint_key:
            return ""
        message = f"{user_id}|{password}".encode()
        return hmac_sha256(self._settings.fingerprint_key, message).hex()[:32]

    # ------------------------------------------------------------ use cases
    def register(
        self, username: str, password: str, confirmation: str, *, ip: str, user_agent: str
    ) -> tuple[UUID, str]:
        """FR-01. Returns the new user and a session token (first factor only):
        the user is then sent to the mandatory TOTP enrolment."""
        name = check_username(username)
        if password != confirmation:
            raise PolicyViolation("The two passwords do not match.")
        check_master_password(password, name)
        if self._users.by_username(name) is not None:
            raise PolicyViolation("This username is already taken.")
        user = self._users.add(UserRow(username=name, password_hash=self._hasher.hash(password)))
        self._bus.publish(
            UserRegistered(user_id=user.id, username=name, ip=ip, user_agent=user_agent)
        )
        token = self._start_session(user.id, second_factor_ok=False, ip=ip, user_agent=user_agent)
        self._db.commit()
        return user.id, token

    def login(self, username: str, password: str, *, ip: str, user_agent: str) -> LoginResult:
        """First factor (FR-02). The session is not usable until the TOTP is verified."""
        name = normalise_username(username)
        user = self._users.by_username(name) if name else None
        if user is None:
            self._hasher.verify(password, _dummy_hash(self._hasher))  # constant-time-ish
            self._bus.publish(
                LoginFailed(
                    user_id=None,
                    username=name[:32],
                    reason="unknown user",
                    ip=ip,
                    user_agent=user_agent,
                )
            )
            self._db.commit()
            return LoginResult(ok=False, error=GENERIC_LOGIN_ERROR)

        if self.is_locked(user):
            self._bus.publish(
                LoginFailed(
                    user_id=user.id,
                    username=name,
                    reason="account locked",
                    ip=ip,
                    user_agent=user_agent,
                )
            )
            self._db.commit()
            return LoginResult(ok=False, error=LOCKED_ERROR)

        if not self._hasher.verify(password, user.password_hash):
            self._bus.publish(
                LoginFailed(
                    user_id=user.id,
                    username=name,
                    reason="wrong password",
                    password_fingerprint=self._fingerprint(user.id, password),
                    ip=ip,
                    user_agent=user_agent,
                )
            )
            self._db.commit()
            # The lockout policy may have locked the account right now.
            self._db.refresh(user)
            return LoginResult(
                ok=False, error=LOCKED_ERROR if self.is_locked(user) else GENERIC_LOGIN_ERROR
            )

        if self._hasher.needs_rehash(user.password_hash):  # Strategy: transparent upgrade
            user.password_hash = self._hasher.hash(password)
        token = self._start_session(user.id, second_factor_ok=False, ip=ip, user_agent=user_agent)
        self._db.commit()
        return LoginResult(ok=True, token=token, user_id=user.id, totp_enrolled=user.totp_enrolled)

    def complete_second_factor(self, session_id: UUID, *, ip: str, user_agent: str) -> str:
        """Replace the half-authenticated session with a new, fully authenticated one.

        Rotating the token after the second factor prevents session fixation.
        """
        old = self._sessions.get(session_id)
        if old is None:
            raise PolicyViolation("The session has expired. Please log in again.")
        user_id = old.user_id
        self._sessions.delete(session_id)
        self._bus.publish(LoginSucceeded(user_id=user_id, ip=ip, user_agent=user_agent))
        token = self._start_session(
            user_id,
            second_factor_ok=True,
            ip=ip,
            user_agent=user_agent,
            reauthenticated_at=self._clock(),
        )
        self._db.commit()
        return token

    def logout(self, session_id: UUID, user_id: UUID, *, ip: str, user_agent: str) -> None:
        self._sessions.delete(session_id)
        self._bus.publish(LoggedOut(user_id=user_id, ip=ip, user_agent=user_agent))
        self._db.commit()

    # ------------------------------------------------------------ account (FR-07, FR-10)
    def _existing_user(self, user_id: UUID) -> UserRow:
        user = self._users.get(user_id)
        if user is None:
            raise PolicyViolation("Unknown account.")
        return user

    def account_summary(self, user_id: UUID) -> AccountSummary:
        user = self._existing_user(user_id)
        return AccountSummary(
            username=user.username,
            created_at=utc(user.created_at) or user.created_at,
            password_changed_at=utc(user.password_changed_at) or user.password_changed_at,
            totp_enrolled=user.totp_enrolled,
        )

    def account_locked(self, user_id: UUID) -> bool:
        return self.is_locked(self._existing_user(user_id))

    def verify_current_password(
        self, user_id: UUID, password: str, *, ip: str, user_agent: str
    ) -> bool:
        """Re-authentication for a critical operation; failures count for the lockout."""
        user = self._existing_user(user_id)
        if self.is_locked(user):
            reason, ok = "account locked", False
        else:
            ok = self._hasher.verify(password, user.password_hash)
            reason = "wrong current password"
        if not ok:
            self._bus.publish(
                LoginFailed(
                    user_id=user.id,
                    username=user.username,
                    reason=reason,
                    password_fingerprint=self._fingerprint(user.id, password),
                    ip=ip,
                    user_agent=user_agent,
                )
            )
        self._db.commit()
        return ok

    def change_password(
        self,
        user_id: UUID,
        new_password: str,
        confirmation: str,
        *,
        keep_session: UUID,
        ip: str,
        user_agent: str,
    ) -> int:
        """FR-07. Call only after the current password and the TOTP were verified.

        Every other session of the user is ended. Vault keys do not depend on the
        master password (server-side envelope encryption, ADR-0002), so nothing has
        to be re-encrypted. Returns the number of sessions ended.
        """
        user = self._existing_user(user_id)
        if new_password != confirmation:
            raise PolicyViolation("The two new passwords do not match.")
        check_master_password(new_password, user.username)
        if self._hasher.verify(new_password, user.password_hash):
            raise PolicyViolation("The new master password must be different from the current one.")
        user.password_hash = self._hasher.hash(new_password)
        user.password_changed_at = self._clock()
        ended = self._sessions.delete_for_user(user.id, keep=keep_session)
        self._bus.publish(MasterPasswordChanged(user_id=user.id, ip=ip, user_agent=user_agent))
        self._db.commit()
        return ended

    def list_sessions(self, user_id: UUID, current: UUID) -> list[SessionView]:
        now = self._clock()
        views = []
        for row in self._sessions.list_for_user(user_id):
            last_seen, expires = utc(row.last_seen_at), utc(row.expires_at)
            if last_seen is None or expires is None:
                continue
            if now >= expires or now - last_seen > self._settings.idle_timeout:
                continue  # expired: removed at its next use
            views.append(
                SessionView(
                    id=row.id,
                    created_at=utc(row.created_at) or row.created_at,
                    last_seen_at=last_seen,
                    ip=row.ip,
                    user_agent=row.user_agent,
                    current=row.id == current,
                )
            )
        return views

    def revoke_session(self, user_id: UUID, session_id: UUID, *, ip: str, user_agent: str) -> bool:
        """FR-10. A user can revoke only their own sessions."""
        row = self._sessions.get(session_id)
        if row is None or row.user_id != user_id:
            return False
        self._sessions.delete(session_id)
        self._bus.publish(
            SessionRevoked(user_id=user_id, session_id=session_id, ip=ip, user_agent=user_agent)
        )
        self._db.commit()
        return True

    def revoke_other_sessions(self, user_id: UUID, keep: UUID, *, ip: str, user_agent: str) -> int:
        others = [s.id for s in self._sessions.list_for_user(user_id) if s.id != keep]
        for session_id in others:
            self._sessions.delete(session_id)
            self._bus.publish(
                SessionRevoked(user_id=user_id, session_id=session_id, ip=ip, user_agent=user_agent)
            )
        self._db.commit()
        return len(others)


class AccountLocker:
    """Lets the lockout policy (audit feature) lock an account through a service.

    The audit feature never touches the users table directly (module view, rule iii).
    """

    def __init__(self, db: Session) -> None:
        self._users = UserRepository(db)

    def lock(self, user_id: UUID, until: datetime) -> None:
        user = self._users.get(user_id)
        if user is not None:
            current = utc(user.locked_until)
            user.locked_until = until if current is None or until > current else current
