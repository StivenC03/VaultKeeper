"""End-to-end tests of registration, login, TOTP, recovery codes and logout."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import FakeClock
from tests.helpers import (
    PASSWORD,
    code,
    enrol,
    login,
    post,
    register,
    second_factor,
    seed_from_setup_page,
    sign_up,
)
from vaultkeeper.auth.data.models import RecoveryCodeRow, SessionRow, UserRow
from vaultkeeper.core.events.events import SecurityEvent
from vaultkeeper.core.security.sessions import SESSION_COOKIE


class Collector:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def on_event(self, event: SecurityEvent) -> None:
        self.events.append(event)

    @property
    def names(self) -> list[str]:
        return [e.name for e in self.events]


@pytest.fixture
def events(app: FastAPI) -> Collector:
    collector = Collector()
    app.state.subscriber_factories.append(lambda db, bus: bus.subscribe(SecurityEvent, collector))
    return collector


def new_client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url="https://testserver")


def rows(app: FastAPI, model):
    with app.state.session_factory() as db:
        return list(db.scalars(select(model)))


# ------------------------------------------------------------------ registration
def test_registration_starts_the_mandatory_totp_enrolment(client: TestClient, events: Collector):
    response = register(client)
    assert response.status_code == 303 and response.headers["location"] == "/2fa/setup"
    assert SESSION_COOKIE in client.cookies
    # With only the first factor the vault is not reachable.
    vault = client.get("/vault", follow_redirects=False)
    assert vault.status_code == 303 and vault.headers["location"] == "/2fa/setup"
    assert events.names == ["UserRegistered"]


@pytest.mark.parametrize(
    ("password", "confirmation", "message"),
    [
        ("short pw", "short pw", "at least 12"),
        ("password1234", "password1234", "too common"),
        ("alice-is-my-name", "alice-is-my-name", "must not contain the username"),
        (PASSWORD, PASSWORD + "x", "do not match"),
    ],
)
def test_weak_or_mismatched_passwords_are_refused(client, password, confirmation, message):
    response = post(
        client,
        "/register",
        {"username": "alice", "password": password, "confirmation": confirmation},
    )
    assert response.status_code == 400 and message in response.text
    assert SESSION_COOKIE not in client.cookies


def test_usernames_are_unique_case_insensitively(app: FastAPI, client: TestClient):
    register(client, "alice")
    other = new_client(app)
    response = register(other, "ALICE")
    assert response.status_code == 400 and "already taken" in response.text


# ------------------------------------------------------------------ enrolment
def test_enrolment_issues_ten_recovery_codes_and_rotates_the_session(
    client: TestClient, totp_clock: FakeClock, events: Collector
):
    register(client)
    half_session = client.cookies[SESSION_COOKIE]
    _, codes = enrol(client, totp_clock)
    assert len(set(codes)) == 10
    assert client.cookies[SESSION_COOKIE] != half_session  # no session fixation
    assert client.get("/vault").status_code == 200
    assert events.names[-2:] == ["TwoFactorEnrolled", "LoginSucceeded"]


def test_enrolment_refuses_a_wrong_code(client: TestClient):
    register(client)
    response = post(client, "/2fa/setup", {"code": "000000"})
    assert response.status_code == 400 and "not valid" in response.text
    assert client.get("/vault", follow_redirects=False).status_code == 303


# ------------------------------------------------------------------ login
def test_login_requires_password_and_totp(
    app: FastAPI, client: TestClient, totp_clock: FakeClock, events: Collector
):
    seed, _ = sign_up(client, totp_clock)
    other = new_client(app)
    first = login(other)
    assert first.status_code == 303 and first.headers["location"] == "/2fa"
    assert other.get("/vault", follow_redirects=False).headers["location"] == "/2fa"

    totp_clock.advance()
    second = second_factor(other, seed, totp_clock)
    assert second.status_code == 303 and second.headers["location"] == "/vault"
    assert "alice" in other.get("/vault").text


@pytest.mark.parametrize(
    ("username", "password"), [("alice", "wrong password!!"), ("bob", PASSWORD)]
)
def test_failed_logins_give_the_same_generic_answer(
    client: TestClient, totp_clock: FakeClock, events: Collector, username, password
):
    sign_up(client, totp_clock)
    client.cookies.clear()
    response = login(client, username, password)
    assert response.status_code == 401
    assert "Invalid username or password." in response.text
    failed = [e for e in events.events if e.name == "LoginFailed"]
    assert len(failed) == 1 and "password" not in failed[0].details()


def test_wrong_totp_code_is_refused(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    other = new_client(app)
    login(other)
    response = post(other, "/2fa", {"code": "123456"})
    assert response.status_code == 401
    assert other.get("/vault", follow_redirects=False).status_code == 303


def test_a_totp_code_cannot_be_replayed(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    seed, _ = sign_up(client, totp_clock)
    totp_clock.advance()
    used = code(seed, totp_clock)
    first = new_client(app)
    login(first)
    assert post(first, "/2fa", {"code": used}).status_code == 303
    second = new_client(app)
    login(second)
    assert post(second, "/2fa", {"code": used}).status_code == 401


def test_locked_account_cannot_log_in(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    from datetime import UTC, datetime, timedelta

    sign_up(client, totp_clock)
    with app.state.session_factory.begin() as db:
        user = db.scalar(select(UserRow))
        user.locked_until = datetime.now(UTC) + timedelta(minutes=5)
    other = new_client(app)
    response = login(other)
    assert response.status_code == 401 and "temporarily locked" in response.text


# ------------------------------------------------------------------ recovery codes
def test_recovery_code_replaces_the_totp_once_and_forces_reenrolment(
    app: FastAPI, client: TestClient, totp_clock: FakeClock, events: Collector
):
    _, codes = sign_up(client, totp_clock)
    lost_phone = new_client(app)
    login(lost_phone)
    response = post(lost_phone, "/2fa/recovery", {"code": codes[0].upper().replace("-", " ")})
    assert response.status_code == 303 and response.headers["location"] == "/2fa/setup"
    # Still no access: a new authenticator must be enrolled first (no single-factor path).
    assert lost_phone.get("/vault", follow_redirects=False).status_code == 303
    totp_clock.advance()
    _, new_codes = enrol(lost_phone, totp_clock)
    assert lost_phone.get("/vault").status_code == 200
    assert "RecoveryCodeUsed" in events.names
    # The old code cannot be used again.
    again = new_client(app)
    login(again)
    assert post(again, "/2fa/recovery", {"code": codes[0]}).status_code == 401
    assert codes[0] not in new_codes


def test_only_the_session_that_used_the_recovery_code_can_reenrol(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    _, codes = sign_up(client, totp_clock)
    owner = new_client(app)
    login(owner)
    post(owner, "/2fa/recovery", {"code": codes[0]})
    # An attacker who knows only the master password logs in meanwhile...
    attacker = new_client(app)
    login(attacker)
    page = attacker.get("/2fa/setup")
    assert page.status_code == 403 and "recovery codes" in page.text
    assert seed_from_setup_page(owner)  # ...while the owner can still enrol


def test_wrong_recovery_code_is_refused(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    other = new_client(app)
    login(other)
    assert post(other, "/2fa/recovery", {"code": "aaaaa-bbbbb"}).status_code == 401


# ------------------------------------------------------------------ logout and storage
def test_logout_ends_the_session(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    response = post(client, "/logout", {}, form_page="/vault")
    assert response.status_code == 303 and response.headers["location"] == "/login"
    assert rows(app, SessionRow) == []
    assert client.get("/vault", follow_redirects=False).headers["location"] == "/login"


def test_no_secret_is_stored_in_clear(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    """QAS-1 (partial): password, TOTP seed, session token and recovery codes."""
    seed, codes = sign_up(client, totp_clock)
    user = rows(app, UserRow)[0]
    assert PASSWORD not in user.password_hash
    assert user.totp_seed_enc is not None and seed.encode() not in user.totp_seed_enc
    assert user.dek_wrapped is not None
    token = client.cookies[SESSION_COOKIE]
    assert all(s.token_hash != token for s in rows(app, SessionRow))
    stored = {r.code_hash for r in rows(app, RecoveryCodeRow)}
    assert not stored & set(codes)


def test_login_page_redirects_users_already_signed_in(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    response = client.get("/login", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/vault"


def test_sessions_expire_after_15_minutes_of_inactivity(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    from datetime import UTC, datetime, timedelta

    from vaultkeeper.auth.data.repositories import SqlSessionStore

    sign_up(client, totp_clock)
    token = client.cookies[SESSION_COOKIE]
    now = datetime.now(UTC)
    store = SqlSessionStore(app.state.session_factory, timedelta(minutes=15), clock=lambda: now)
    assert store.load(token) is not None
    later = SqlSessionStore(
        app.state.session_factory, timedelta(minutes=15), clock=lambda: now + timedelta(minutes=16)
    )
    assert later.load(token) is None
    assert rows(app, SessionRow) == []  # the expired session is deleted
