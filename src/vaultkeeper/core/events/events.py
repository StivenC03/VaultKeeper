"""Security events: immutable facts published on the event bus (Observer pattern).

Events carry all the data that subscribers need (user, time, IP address,
user agent), so subscribers never call back the publisher. They never carry
secrets: no passwords, keys, TOTP codes or decrypted vault fields.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True, kw_only=True)
class SecurityEvent:
    """Base class of every security event (abstract: never published as such)."""

    user_id: UUID | None
    ip: str = ""
    user_agent: str = ""
    occurred_at: datetime = field(default_factory=_now)

    @property
    def name(self) -> str:
        return type(self).__name__

    def details(self) -> dict[str, str]:
        """Event-specific, non-secret attributes recorded in the audit log."""
        return {}


# --------------------------------------------------------------- authentication
@dataclass(frozen=True, kw_only=True)
class UserRegistered(SecurityEvent):
    username: str

    def details(self) -> dict[str, str]:
        return {"username": self.username}


@dataclass(frozen=True, kw_only=True)
class LoginSucceeded(SecurityEvent):
    """Both factors accepted: the session is fully authenticated."""


@dataclass(frozen=True, kw_only=True)
class LoginFailed(SecurityEvent):
    """Wrong password or wrong second factor. ``user_id`` is None for unknown users."""

    username: str
    reason: str
    #: Fingerprint of the wrong password, so that repeated submissions of the same
    #: wrong password count once (AD, Section 4.4). It is a keyed hash, never the password.
    password_fingerprint: str = ""

    def details(self) -> dict[str, str]:
        return {"username": self.username, "reason": self.reason}


@dataclass(frozen=True, kw_only=True)
class AccountLocked(SecurityEvent):
    until: datetime

    def details(self) -> dict[str, str]:
        return {"until": self.until.isoformat(timespec="seconds")}


@dataclass(frozen=True, kw_only=True)
class LoggedOut(SecurityEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class TwoFactorEnrolled(SecurityEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class RecoveryCodeUsed(SecurityEvent):
    remaining: int

    def details(self) -> dict[str, str]:
        return {"remaining": str(self.remaining)}


@dataclass(frozen=True, kw_only=True)
class MasterPasswordChanged(SecurityEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class SessionRevoked(SecurityEvent):
    session_id: UUID

    def details(self) -> dict[str, str]:
        return {"session_id": str(self.session_id)}


# --------------------------------------------------------------- vault
@dataclass(frozen=True, kw_only=True)
class EntryEvent(SecurityEvent):
    entry_id: UUID

    def details(self) -> dict[str, str]:
        return {"entry_id": str(self.entry_id)}


@dataclass(frozen=True, kw_only=True)
class EntryViewed(EntryEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class EntryCreated(EntryEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class EntryUpdated(EntryEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class EntryDeleted(EntryEvent):
    pass


@dataclass(frozen=True, kw_only=True)
class AccessDenied(SecurityEvent):
    """A request touched an object or route the user is not allowed to access."""

    resource: str

    def details(self) -> dict[str, str]:
        return {"resource": self.resource}


# --------------------------------------------------------------- operator
@dataclass(frozen=True, kw_only=True)
class KeyRotated(SecurityEvent):
    new_version: int
    rewrapped_keys: int

    def details(self) -> dict[str, str]:
        return {"new_version": str(self.new_version), "rewrapped_keys": str(self.rewrapped_keys)}
