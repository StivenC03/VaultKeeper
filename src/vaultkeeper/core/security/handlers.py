"""Security handlers: Chain of Responsibility + Template Method.

``SecurityHandler.handle`` is the template method: it is written once and never
overridden. It calls the primitive operation ``check``, the only method that
subclasses implement, so a handler contains only its own rule and cannot break
the protocol of the chain (a failure stops the request, a success forwards it).
Handlers are ordered from the cheapest to the most expensive.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import final

from vaultkeeper.core.security.context import Decision, RequestContext
from vaultkeeper.core.security.csrf import CSRF_COOKIE, CSRF_FIELD, CsrfProtector
from vaultkeeper.core.security.ratelimit import RateLimiter
from vaultkeeper.core.security.sessions import SESSION_COOKIE, SessionStore

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

LOGIN_PAGE = "/login"
TWO_FACTOR_PAGE = "/2fa"
TWO_FACTOR_SETUP_PAGE = "/2fa/setup"
REAUTH_PAGE = "/account/reauthenticate"


class SecurityHandler(ABC):
    """Abstract handler of the security chain."""

    def __init__(self) -> None:
        self._next: SecurityHandler | None = None

    def set_next(self, handler: SecurityHandler) -> SecurityHandler:
        self._next = handler
        return handler

    @property
    def next(self) -> SecurityHandler | None:
        return self._next

    @final
    def handle(self, ctx: RequestContext) -> Decision:  # template method
        decision = self.check(ctx)
        if not decision.is_continue:
            return decision  # the first failure stops the chain
        return self._next.handle(ctx) if self._next else Decision.CONTINUE

    @abstractmethod
    def check(self, ctx: RequestContext) -> Decision:  # primitive operation
        ...


class RateLimitHandler(SecurityHandler):
    """Throttles requests per client IP and route group (429 Too Many Requests)."""

    def __init__(self, limiter: RateLimiter, bucket: str, limit: int, window_seconds: int = 60):
        super().__init__()
        self.limiter = limiter
        self.bucket = bucket
        self.limit = limit
        self.window_seconds = window_seconds

    def check(self, ctx: RequestContext) -> Decision:
        key = f"{self.bucket}:{ctx.client_ip}"
        if self.limiter.hit(key, self.limit, self.window_seconds):
            return Decision.CONTINUE
        return ctx.stop(429, "too many requests")


class SessionHandler(SecurityHandler):
    """Loads the server-side session and attaches it (and the principal) to the context."""

    def __init__(self, sessions: SessionStore, required: bool = True):
        super().__init__()
        self.sessions = sessions
        self.required = required

    def check(self, ctx: RequestContext) -> Decision:
        token = ctx.request.cookies.get(SESSION_COOKIE)
        ctx.session = self.sessions.load(token) if token else None
        if ctx.session is None and self.required:
            return Decision.redirect(LOGIN_PAGE, "no valid session")
        return Decision.CONTINUE


class CsrfHandler(SecurityHandler):
    """Rejects state-changing requests without a valid CSRF token (403)."""

    def __init__(self, protector: CsrfProtector):
        super().__init__()
        self.protector = protector

    def check(self, ctx: RequestContext) -> Decision:
        if ctx.method in SAFE_METHODS:
            return Decision.CONTINUE
        token = ctx.form.get(CSRF_FIELD) if ctx.form is not None else None
        seed = ctx.request.cookies.get(CSRF_COOKIE)
        if self.protector.verify(seed, token if isinstance(token, str) else None):
            return Decision.CONTINUE
        return ctx.stop(403, "invalid or missing CSRF token")


class TwoFactorHandler(SecurityHandler):
    """Requires the second factor; with ``step_up`` also a recent re-authentication."""

    def __init__(
        self,
        step_up: bool = False,
        step_up_minutes: int = 5,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        super().__init__()
        self.step_up = step_up
        self.step_up_window = timedelta(minutes=step_up_minutes)
        self.clock = clock

    def check(self, ctx: RequestContext) -> Decision:
        session = ctx.session
        if session is None:
            return Decision.redirect(LOGIN_PAGE, "no valid session")
        if not session.totp_enrolled:
            return Decision.redirect(TWO_FACTOR_SETUP_PAGE, "TOTP enrolment required")
        if not session.second_factor_ok:
            return Decision.redirect(TWO_FACTOR_PAGE, "second factor required")
        if self.step_up:
            when = session.reauthenticated_at
            if when is None or self.clock() - when > self.step_up_window:
                return Decision.redirect(f"{REAUTH_PAGE}?next={ctx.path}", "step-up required")
        return Decision.CONTINUE


@dataclass(frozen=True)
class RouteRule:
    path_prefix: str
    allows: Callable[[RequestContext], bool]


class RoutePolicy:
    """Route-level authorisation: the first rule whose prefix matches decides.

    Object-level authorisation (may this user touch *this* entry?) is enforced
    separately by the OwnershipProxy at the data-access boundary.
    """

    def __init__(self, rules: list[RouteRule], default: Callable[[RequestContext], bool]):
        self.rules = rules
        self.default = default

    def allows(self, ctx: RequestContext) -> bool:
        for rule in self.rules:
            if ctx.path.startswith(rule.path_prefix):
                return rule.allows(ctx)
        return self.default(ctx)


def fully_authenticated(ctx: RequestContext) -> bool:
    return ctx.principal is not None and ctx.second_factor_ok


def nobody(_: RequestContext) -> bool:
    return False


#: Operator functions are never exposed on the web (AD, Section 8.5).
DEFAULT_ROUTE_POLICY = RoutePolicy(
    rules=[RouteRule("/admin", nobody), RouteRule("/operator", nobody)],
    default=fully_authenticated,
)


class AuthorizationHandler(SecurityHandler):
    """Checks that the principal may call the route (403 Forbidden)."""

    def __init__(self, policy: RoutePolicy = DEFAULT_ROUTE_POLICY):
        super().__init__()
        self.policy = policy

    def check(self, ctx: RequestContext) -> Decision:
        if self.policy.allows(ctx):
            return Decision.CONTINUE
        return ctx.stop(403, "not authorised for this route")
