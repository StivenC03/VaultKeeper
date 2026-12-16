"""Tests of the account page: master password change (FR-07) and sessions (FR-10)."""

from __future__ import annotations

import re

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import FakeClock
from tests.helpers import PASSWORD, code, login, post, second_factor, sign_up
from vaultkeeper.audit.data.models import AuditRecordRow
from vaultkeeper.auth.data.models import SessionRow

NEW_PASSWORD = "a brand new and long master password"
SESSION_ID_RE = re.compile(r"/account/sessions/([0-9a-f-]{36})/revoke")


def new_client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url="https://testserver")


def change(client: TestClient, seed: str, clock: FakeClock, **overrides: str):
    clock.advance()
    data = {
        "current": PASSWORD,
        "new": NEW_PASSWORD,
        "confirmation": NEW_PASSWORD,
        "code": code(seed, clock),
    } | overrides
    return post(client, "/account/password", data, form_page="/account")


def logged_in(app: FastAPI, seed: str, clock: FakeClock, password: str = PASSWORD) -> TestClient:
    other = new_client(app)
    assert login(other, password=password).status_code == 303
    clock.advance()
    assert second_factor(other, seed, clock).status_code == 303
    return other


def audit_events(app: FastAPI) -> list[str]:
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditRecordRow.event).order_by(AuditRecordRow.id)))


# ------------------------------------------------------------------ FR-07
def test_master_password_change_requires_both_factors_and_ends_other_sessions(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    seed, _ = sign_up(client, totp_clock)
    laptop = logged_in(app, seed, totp_clock)
    response = change(client, seed, totp_clock)
    assert response.status_code == 303 and response.headers["location"] == "/account?done=password"
    assert "Master password changed" in client.get("/account?done=password").text
    # The other session was ended, the current one is still valid.
    assert laptop.get("/vault", follow_redirects=False).headers["location"] == "/login"
    assert client.get("/vault").status_code == 200
    # Only the new password works now.
    assert "Invalid username or password." in login(new_client(app)).text
    logged_in(app, seed, totp_clock, password=NEW_PASSWORD)
    assert "MasterPasswordChanged" in audit_events(app)


def test_vault_entries_stay_readable_after_the_change(client: TestClient, totp_clock: FakeClock):
    seed, _ = sign_up(client, totp_clock)
    saved = post(client, "/vault/new", {"title": "Mail", "password": "kept-secret-123"})
    change(client, seed, totp_clock)
    assert "kept-secret-123" in client.get(saved.headers["location"]).text


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"current": "not my password!!"}, "current master password is not correct"),
        ({"code": "000000"}, "authenticator app is not valid"),
        ({"confirmation": "something else entirely"}, "do not match"),
        ({"new": "password1234", "confirmation": "password1234"}, "too common"),
        ({"new": PASSWORD, "confirmation": PASSWORD}, "must be different"),
    ],
)
def test_refused_changes_keep_the_old_password(
    app: FastAPI, client: TestClient, totp_clock: FakeClock, overrides, message
):
    seed, _ = sign_up(client, totp_clock)
    response = change(client, seed, totp_clock, **overrides)
    assert response.status_code == 400 and message in response.text
    assert login(new_client(app)).status_code == 303  # old password still valid


def test_wrong_current_passwords_count_towards_the_lockout(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    """A stolen session cannot be used to guess the master password without limit."""
    seed, _ = sign_up(client, totp_clock)
    for i in range(10):
        change(client, seed, totp_clock, current=f"guess number {i}")
    response = change(client, seed, totp_clock)
    assert response.status_code == 400 and "temporarily locked" in response.text


# ------------------------------------------------------------------ FR-10
def test_sessions_are_listed_and_can_be_revoked(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    seed, _ = sign_up(client, totp_clock)
    phone = logged_in(app, seed, totp_clock)
    page = client.get("/account").text
    assert "this session" in page
    (other_id,) = SESSION_ID_RE.findall(page)  # only the other session has a button
    response = post(client, f"/account/sessions/{other_id}/revoke", {}, form_page="/account")
    assert response.headers["location"] == "/account?done=revoked"
    assert phone.get("/vault", follow_redirects=False).headers["location"] == "/login"
    assert "SessionRevoked" in audit_events(app)


def test_revoke_all_other_sessions(app: FastAPI, client: TestClient, totp_clock: FakeClock):
    seed, _ = sign_up(client, totp_clock)
    others = [logged_in(app, seed, totp_clock) for _ in range(2)]
    post(client, "/account/sessions/revoke-others", {}, form_page="/account")
    for other in others:
        assert other.get("/vault", follow_redirects=False).status_code == 303
    with app.state.session_factory() as db:
        assert len(db.scalars(select(SessionRow)).all()) == 1


def test_users_cannot_revoke_sessions_of_others(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    from vaultkeeper.auth.data.models import UserRow

    sign_up(client, totp_clock, "alice")
    bob = new_client(app)
    sign_up(bob, totp_clock, "bob")
    with app.state.session_factory() as db:
        alice_sessions = db.scalars(
            select(SessionRow.id).join(UserRow).where(UserRow.username == "alice")
        ).all()
    assert len(alice_sessions) == 1
    for target in (str(alice_sessions[0]), "not-a-uuid"):
        response = post(bob, f"/account/sessions/{target}/revoke", {}, form_page="/account")
        assert response.status_code == 404
    assert client.get("/vault").status_code == 200  # Alice is still logged in


def test_account_page_requires_full_authentication(app: FastAPI):
    response = new_client(app).get("/account", follow_redirects=False)
    assert response.headers["location"] == "/login"
