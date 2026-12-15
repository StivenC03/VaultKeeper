"""Tests of the audit feature: hash-chained log, lockout policy, notifications, log page."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from tests.conftest import FakeClock
from tests.helpers import PASSWORD, login, post, second_factor, sign_up
from vaultkeeper.audit.data.models import AuditRecordRow, NotificationRow
from vaultkeeper.audit.domain.lockout import LockoutRules
from vaultkeeper.audit.services import AuditService
from vaultkeeper.auth.data.models import UserRow
from vaultkeeper.cli import main as cli_main


def new_client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url="https://testserver")


def audit(app: FastAPI) -> AuditService:
    return AuditService(app.state.session_factory(), app.state.settings.secrets.audit_mac_key)


def events(app: FastAPI) -> list[str]:
    with app.state.session_factory() as db:
        return list(db.scalars(select(AuditRecordRow.event).order_by(AuditRecordRow.id)))


def user(app: FastAPI) -> UserRow:
    with app.state.session_factory() as db:
        return db.scalars(select(UserRow)).one()


# ------------------------------------------------------------------ audit log
def test_every_security_event_is_recorded_in_order(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    app = client.app
    assert events(app) == ["UserRegistered", "TwoFactorEnrolled", "LoginSucceeded"]
    assert audit(app).verify_chain().ok


def test_verification_detects_a_modified_record(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    app = client.app
    with app.state.session_factory.begin() as db:
        db.execute(text("UPDATE audit_records SET ip = '10.6.6.6' WHERE id = 2"))
    result = audit(app).verify_chain()
    assert not result.ok and result.first_broken_index == 2 and result.records == 2


def test_verification_detects_a_deleted_record(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    app = client.app
    with app.state.session_factory.begin() as db:
        db.execute(text("DELETE FROM audit_records WHERE id = 1"))
    assert audit(app).verify_chain().first_broken_index == 1


def test_operator_cli_verifies_the_log(tmp_path, settings, capsys):
    """FR-12 through the command-line interface, on a file database."""
    from dataclasses import replace

    from vaultkeeper.app import create_app
    from vaultkeeper.models import metadata

    file_settings = replace(settings, database_url=f"sqlite:///{tmp_path / 'vk.db'}")
    app = create_app(file_settings)
    metadata.create_all(app.state.engine)
    from vaultkeeper.core.crypto.hashing import FastTestHasher

    app.state.password_hasher = FastTestHasher()
    with new_client(app) as c:
        post(c, "/register", {"username": "alice", "password": PASSWORD, "confirmation": PASSWORD})
    assert cli_main(["verify-log"], settings=file_settings) == 0
    assert "OK: audit log intact (1 records" in capsys.readouterr().out
    with app.state.session_factory.begin() as db:
        db.execute(text("UPDATE audit_records SET event = 'Nothing'"))
    assert cli_main(["verify-log"], settings=file_settings) == 2
    assert "ALERT" in capsys.readouterr().err
    app.state.engine.dispose()


# ------------------------------------------------------------------ lockout (QAS-2)
def test_ten_distinct_wrong_passwords_lock_the_account(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock)
    attacker = new_client(app)
    for i in range(9):
        assert "Invalid username or password." in login(attacker, password=f"guess number {i}").text
    tenth = login(attacker, password="guess number 9")
    assert "temporarily locked" in tenth.text
    # Even the right password is now refused...
    assert "temporarily locked" in login(new_client(app), password=PASSWORD).text
    locked_until = user(app).locked_until
    assert locked_until is not None
    # ...and the log shows the lock right after the failure that caused it.
    log = events(app)
    assert log[-3:] == ["LoginFailed", "AccountLocked", "LoginFailed"]
    with app.state.session_factory() as db:
        messages = list(db.scalars(select(NotificationRow.message)))
    assert any("locked" in m for m in messages)


def test_the_same_wrong_password_counts_once(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock)
    attacker = new_client(app)
    for _ in range(11):  # more than the limit of 10 (and within the rate limit)
        login(attacker, password="the same wrong one")
    assert user(app).locked_until is None
    assert login(new_client(app)).status_code == 303


def test_the_owner_can_log_in_again_when_the_lock_expires(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    seed, _ = sign_up(client, totp_clock)
    attacker = new_client(app)
    for i in range(10):
        login(attacker, password=f"guess number {i}")
    with app.state.session_factory.begin() as db:
        db.scalars(select(UserRow)).one().locked_until = datetime.now(UTC) - timedelta(seconds=1)
    owner = new_client(app)
    assert login(owner).status_code == 303
    totp_clock.advance()
    assert second_factor(owner, seed, totp_clock).headers["location"] == "/vault"


def test_wrong_totp_codes_also_count_towards_the_lockout(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock)
    attacker = new_client(app)  # knows the password, guesses the code
    login(attacker)
    for _ in range(10):
        post(attacker, "/2fa", {"code": "000000"})
    assert user(app).locked_until is not None
    response = post(attacker, "/2fa", {"code": "000000"})
    assert "temporarily locked" in response.text


def test_lock_durations_are_progressive_and_capped():
    rules = LockoutRules()
    assert [rules.lock_duration(n).seconds // 60 for n in range(5)] == [5, 10, 15, 15, 15]


# ------------------------------------------------------------------ log page (FR-06)
def test_log_page_shows_only_the_users_own_events(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock, "alice")
    bob = new_client(app)
    sign_up(bob, totp_clock, "bob")
    login(new_client(app), "alice", "wrong password 123")
    page = client.get("/log")
    assert page.status_code == 200
    assert "Failed login" in page.text and "Two-factor authentication activated" in page.text
    assert page.text.count("Account created") == 1  # bob's events are not shown


def test_notifications_can_be_dismissed(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    assert "New notifications" in client.get("/log").text
    response = post(client, "/notifications/dismiss", {}, form_page="/log")
    assert response.status_code == 303
    assert "New notifications" not in client.get("/log").text


def test_log_page_requires_full_authentication(app: FastAPI):
    response = new_client(app).get("/log", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"


@pytest.mark.parametrize("page", ["0", "-1", "abc"])
def test_log_page_rejects_bad_page_numbers(client: TestClient, totp_clock: FakeClock, page):
    sign_up(client, totp_clock)
    assert client.get(f"/log?page={page}").status_code in (400, 422)
