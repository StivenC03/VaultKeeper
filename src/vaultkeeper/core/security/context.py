"""Request context and decisions exchanged by the security handlers."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, ClassVar
from uuid import UUID

from starlette.datastructures import FormData
from starlette.requests import Request

from vaultkeeper.core.security.sessions import SessionInfo


class DecisionKind(Enum):
    CONTINUE = "continue"
    REDIRECT = "redirect"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    """Value object returned by every handler: go on, or stop with a response."""

    kind: DecisionKind
    status: int = 200
    location: str | None = None
    reason: str = ""

    CONTINUE: ClassVar[Decision]

    @classmethod
    def redirect(cls, location: str, reason: str = "") -> Decision:
        return cls(DecisionKind.REDIRECT, status=303, location=location, reason=reason)

    @classmethod
    def deny(cls, status: int, reason: str) -> Decision:
        return cls(DecisionKind.DENY, status=status, reason=reason)

    @property
    def is_continue(self) -> bool:
        return self.kind is DecisionKind.CONTINUE


Decision.CONTINUE = Decision(DecisionKind.CONTINUE)


@dataclass
class RequestContext:
    """What the handlers know about the request; handlers may enrich it.

    For example SessionHandler attaches the session and the principal, which
    TwoFactorHandler and AuthorizationHandler then read.
    """

    request: Request
    group: str
    form: FormData | None = None
    session: SessionInfo | None = None
    attributes: dict[str, Any] = field(default_factory=dict)

    @property
    def method(self) -> str:
        return self.request.method

    @property
    def path(self) -> str:
        return self.request.url.path

    @property
    def client_ip(self) -> str:
        return self.request.client.host if self.request.client else "unknown"

    @property
    def user_agent(self) -> str:
        return self.request.headers.get("user-agent", "")[:256]

    @property
    def principal(self) -> UUID | None:
        """The authenticated user (first factor at least), if any."""
        return self.session.user_id if self.session else None

    @property
    def second_factor_ok(self) -> bool:
        return bool(self.session and self.session.second_factor_ok)

    def stop(self, status: int, reason: str) -> Decision:
        return Decision.deny(status, reason)
