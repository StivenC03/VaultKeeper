"""Unit tests of the security chain: Chain of Responsibility, Template Method, Builder."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from starlette.datastructures import FormData

from tests.conftest import make_request
from vaultkeeper.app import CHAIN_CONFIG, handler_registry
from vaultkeeper.core.security.builder import (
    SecurityChainBuilder,
    UnknownHandlerError,
    chain_names,
)
from vaultkeeper.core.security.context import Decision, DecisionKind, RequestContext
from vaultkeeper.core.security.csrf import CSRF_COOKIE, CSRF_FIELD, CsrfProtector
from vaultkeeper.core.security.handlers import (
    AuthorizationHandler,
    CsrfHandler,
    RateLimitHandler,
    SecurityHandler,
    SessionHandler,
    TwoFactorHandler,
)
from vaultkeeper.core.security.ratelimit import InMemoryRateLimiter
from vaultkeeper.core.security.sessions import SESSION_COOKIE, SessionInfo

NOW = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)


def session_info(**overrides) -> SessionInfo:
    values = dict(
        session_id=uuid4(),
        user_id=uuid4(),
        username="alice",
        second_factor_ok=True,
        totp_enrolled=True,
        created_at=NOW,
        last_seen_at=NOW,
    )
    values.update(overrides)
    return SessionInfo(**values)


class FakeSessions:
    def __init__(self, sessions: dict[str, SessionInfo] | None = None):
        self.sessions = sessions or {}

    def load(self, token: str) -> SessionInfo | None:
        return self.sessions.get(token)


class Recorder(SecurityHandler):
    def __init__(self, name: str, log: list[str], decision: Decision = Decision.CONTINUE):
        super().__init__()
        self.name, self.log, self.decision = name, log, decision

    def check(self, ctx: RequestContext) -> Decision:
        self.log.append(self.name)
        return self.decision


def ctx_for(method="GET", path="/vault", cookies=None, form=None, session=None) -> RequestContext:
    ctx = RequestContext(make_request(method, path, cookies), group="test", form=form)
    ctx.session = session
    return ctx


# ------------------------------------------------------------- template method
def test_every_handler_runs_when_all_checks_pass():
    log: list[str] = []
    head = Recorder("a", log)
    head.set_next(Recorder("b", log)).set_next(Recorder("c", log))
    assert head.handle(ctx_for()) is Decision.CONTINUE
    assert log == ["a", "b", "c"]


def test_first_failure_stops_the_chain():
    log: list[str] = []
    head = Recorder("a", log)
    head.set_next(Recorder("b", log, Decision.deny(403, "no"))).set_next(Recorder("c", log))
    decision = head.handle(ctx_for())
    assert decision.kind is DecisionKind.DENY and decision.status == 403
    assert log == ["a", "b"]  # "c" (e.g. the database) is never reached


def test_handle_cannot_be_overridden_by_subclasses():
    assert getattr(SecurityHandler.handle, "__final__", False)


# ------------------------------------------------------------- handlers
def test_rate_limit_returns_429_after_the_limit():
    handler = RateLimitHandler(InMemoryRateLimiter(clock=lambda: 1000.0), "login", limit=3)
    decisions = [handler.check(ctx_for()) for _ in range(4)]
    assert [d.is_continue for d in decisions] == [True, True, True, False]
    assert decisions[-1].status == 429


def test_rate_limit_counts_each_ip_separately():
    handler = RateLimitHandler(InMemoryRateLimiter(clock=lambda: 1000.0), "login", limit=1)
    a = RequestContext(make_request(client_ip="198.51.100.1"), group="t")
    b = RequestContext(make_request(client_ip="198.51.100.2"), group="t")
    assert handler.check(a).is_continue and handler.check(b).is_continue
    assert not handler.check(a).is_continue


def test_session_handler_attaches_session_and_principal():
    info = session_info()
    handler = SessionHandler(FakeSessions({"tok": info}))
    ctx = ctx_for(cookies={SESSION_COOKIE: "tok"})
    assert handler.check(ctx).is_continue
    assert ctx.session == info and ctx.principal == info.user_id


@pytest.mark.parametrize("cookies", [{}, {SESSION_COOKIE: "unknown"}])
def test_required_session_redirects_to_login(cookies):
    decision = SessionHandler(FakeSessions()).check(ctx_for(cookies=cookies))
    assert decision.kind is DecisionKind.REDIRECT and decision.location == "/login"


def test_optional_session_lets_anonymous_users_through():
    ctx = ctx_for()
    assert SessionHandler(FakeSessions(), required=False).check(ctx).is_continue
    assert ctx.principal is None


def test_csrf_ignores_safe_methods():
    assert CsrfHandler(CsrfProtector(b"k" * 32)).check(ctx_for("GET")).is_continue


def test_csrf_accepts_a_valid_token():
    protector = CsrfProtector(b"k" * 32)
    seed = protector.new_seed()
    form = FormData({CSRF_FIELD: protector.token_for(seed)})
    ctx = ctx_for("POST", cookies={CSRF_COOKIE: seed}, form=form)
    assert CsrfHandler(protector).check(ctx).is_continue


@pytest.mark.parametrize("case", ["no cookie", "no field", "wrong token", "other seed"])
def test_csrf_rejects_forged_requests(case):
    protector = CsrfProtector(b"k" * 32)
    seed = protector.new_seed()
    cookies = {} if case == "no cookie" else {CSRF_COOKIE: seed}
    token = {
        "no cookie": protector.token_for(seed),
        "no field": None,
        "wrong token": "00" * 32,
        "other seed": protector.token_for(protector.new_seed()),
    }[case]
    form = FormData({CSRF_FIELD: token} if token else {})
    decision = CsrfHandler(protector).check(ctx_for("POST", cookies=cookies, form=form))
    assert decision.status == 403


def test_two_factor_redirects_to_enrolment_then_to_code_page():
    handler = TwoFactorHandler()
    not_enrolled = handler.check(ctx_for(session=session_info(totp_enrolled=False)))
    assert not_enrolled.location == "/2fa/setup"
    no_code = handler.check(ctx_for(session=session_info(second_factor_ok=False)))
    assert no_code.location == "/2fa"
    assert handler.check(ctx_for(session=session_info())).is_continue


def test_step_up_requires_a_recent_reauthentication():
    handler = TwoFactorHandler(step_up=True, step_up_minutes=5, clock=lambda: NOW)
    old = session_info(reauthenticated_at=NOW - timedelta(minutes=6))
    recent = session_info(reauthenticated_at=NOW - timedelta(minutes=1))
    path = "/account/password"
    assert handler.check(ctx_for(path=path, session=old)).location.startswith(
        "/account/reauthenticate"
    )
    assert handler.check(ctx_for(path=path, session=recent)).is_continue


def test_authorization_requires_a_fully_authenticated_user():
    handler = AuthorizationHandler()
    assert handler.check(ctx_for(session=session_info())).is_continue
    assert handler.check(ctx_for(session=session_info(second_factor_ok=False))).status == 403
    assert handler.check(ctx_for(session=None)).status == 403


def test_operator_routes_are_never_reachable_from_the_web():
    handler = AuthorizationHandler()
    assert handler.check(ctx_for(path="/admin/keys", session=session_info())).status == 403


# ------------------------------------------------------------- builder
def make_builder() -> SecurityChainBuilder:
    registry = handler_registry(InMemoryRateLimiter(), FakeSessions(), CsrfProtector(b"k" * 32))
    return SecurityChainBuilder(registry, CHAIN_CONFIG)


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("public", ["RateLimitHandler"]),
        ("login", ["RateLimitHandler", "SessionHandler", "CsrfHandler"]),
        ("second_factor", ["RateLimitHandler", "SessionHandler", "CsrfHandler"]),
        (
            "protected",
            [
                "RateLimitHandler",
                "SessionHandler",
                "CsrfHandler",
                "TwoFactorHandler",
                "AuthorizationHandler",
            ],
        ),
    ],
)
def test_each_route_group_has_the_documented_chain(group, expected):
    """The order of the checks is the one of the AD (Section 5.4): cheapest first."""
    assert chain_names(make_builder().for_group(group)) == expected


def test_step_up_group_requires_reauthentication():
    head = make_builder().for_group("step_up")
    two_factor = head.next.next.next
    assert isinstance(two_factor, TwoFactorHandler) and two_factor.step_up


def test_builder_rejects_unknown_handlers():
    with pytest.raises(UnknownHandlerError):
        make_builder().add("ip_allow_list")


def test_new_check_needs_only_a_registry_entry_and_config_line():
    """QAS-6: a new handler is added without modifying the existing ones."""

    class IpAllowListHandler(SecurityHandler):
        def __init__(self, allowed: set[str]):
            super().__init__()
            self.allowed = allowed

        def check(self, ctx):
            return Decision.CONTINUE if ctx.client_ip in self.allowed else ctx.stop(403, "ip")

    registry = {"allow_list": IpAllowListHandler}
    config = {"admin": [("allow_list", {"allowed": {"127.0.0.1"}})]}
    head = SecurityChainBuilder(registry, config).for_group("admin")
    assert head.handle(ctx_for()).status == 403
