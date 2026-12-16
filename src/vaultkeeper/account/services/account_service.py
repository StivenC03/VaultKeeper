"""Account use cases: change the master password (FR-07) and manage sessions (FR-10).

The account feature has no data of its own: it orchestrates the public services
of the auth feature (module view, rule iii: features interact through services).
"""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from vaultkeeper.auth.services import (
    AuthService,
    PolicyViolation,
    SessionView,
    TwoFactorService,
)
from vaultkeeper.auth.services.auth_service import LOCKED_ERROR

__all__ = ["AccountPage", "AccountService", "PasswordChangeRefused"]


class PasswordChangeRefused(Exception):
    """The change was refused; the message is shown to the user."""


@dataclass(frozen=True)
class AccountPage:
    username: str
    created_at: object
    password_changed_at: object
    recovery_codes_left: int
    sessions: list[SessionView]


class AccountService:
    def __init__(self, auth: AuthService, two_factor: TwoFactorService) -> None:
        self._auth = auth
        self._two_factor = two_factor

    def page(self, user_id: UUID, session_id: UUID) -> AccountPage:
        summary = self._auth.account_summary(user_id)
        return AccountPage(
            username=summary.username,
            created_at=summary.created_at,
            password_changed_at=summary.password_changed_at,
            recovery_codes_left=self._two_factor.recovery_codes_left(user_id),
            sessions=self._auth.list_sessions(user_id, session_id),
        )

    def change_master_password(
        self,
        user_id: UUID,
        session_id: UUID,
        *,
        current: str,
        new: str,
        confirmation: str,
        code: str,
        ip: str,
        user_agent: str,
    ) -> int:
        """FR-07: both factors are required again (step-up), then the password changes.

        Returns the number of other sessions that were ended.
        """
        if self._auth.account_locked(user_id):
            raise PasswordChangeRefused(LOCKED_ERROR)
        if not self._auth.verify_current_password(user_id, current, ip=ip, user_agent=user_agent):
            raise PasswordChangeRefused("The current master password is not correct.")
        if not self._two_factor.verify(user_id, code, ip=ip, user_agent=user_agent):
            raise PasswordChangeRefused("The code from the authenticator app is not valid.")
        try:
            return self._auth.change_password(
                user_id, new, confirmation, keep_session=session_id, ip=ip, user_agent=user_agent
            )
        except PolicyViolation as exc:
            raise PasswordChangeRefused(str(exc)) from exc

    def revoke_session(self, user_id: UUID, session_id: UUID, *, ip: str, user_agent: str) -> bool:
        return self._auth.revoke_session(user_id, session_id, ip=ip, user_agent=user_agent)

    def revoke_other_sessions(
        self, user_id: UUID, current: UUID, *, ip: str, user_agent: str
    ) -> int:
        return self._auth.revoke_other_sessions(user_id, current, ip=ip, user_agent=user_agent)
