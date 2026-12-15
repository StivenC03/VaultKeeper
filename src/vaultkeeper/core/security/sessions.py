"""Port for server-side sessions, used by the security chain.

The chain (core) only depends on this interface; the SQL implementation lives
in the auth feature and is injected by the composition root (vaultkeeper.app).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

SESSION_COOKIE = "vk_session"


@dataclass(frozen=True)
class SessionInfo:
    session_id: UUID
    user_id: UUID
    username: str
    second_factor_ok: bool
    totp_enrolled: bool
    created_at: datetime
    last_seen_at: datetime
    #: Set after a fresh re-authentication, for critical operations (step-up).
    reauthenticated_at: datetime | None = None


class SessionStore(Protocol):
    def load(self, token: str) -> SessionInfo | None:
        """Return the live session for a cookie token, refreshing its idle timer.

        Expired or revoked sessions return None.
        """
        ...
