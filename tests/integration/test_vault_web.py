"""Integration tests of the vault pages, with QAS-1 and the QAS-3 ownership matrix."""

from __future__ import annotations

import re
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import FakeClock
from tests.helpers import csrf, post, sign_up
from vaultkeeper.audit.data.models import AuditRecordRow
from vaultkeeper.vault.data.models import FIELDS, VaultEntryRow

ENTRY = {
    "title": "University mail",
    "url": "https://mail.poliba.it",
    "username": "s.cfarku@studenti.poliba.it",
    "password": "Very-Secret-Password-42!",
    "notes": "Recovery e-mail: the personal one",
    "tags": "study, email",
}
ID_RE = re.compile(r"/vault/([0-9a-f-]{36})\?saved=1")


def new_client(app: FastAPI) -> TestClient:
    return TestClient(app, base_url="https://testserver")


def create(client: TestClient, **overrides: str) -> str:
    response = post(client, "/vault/new", {**ENTRY, **overrides})
    assert response.status_code == 303, response.text
    match = ID_RE.search(response.headers["location"])
    assert match
    return match.group(1)


@pytest.fixture
def alice(client: TestClient, totp_clock: FakeClock) -> TestClient:
    sign_up(client, totp_clock, "alice")
    return client


# ------------------------------------------------------------------ CRUD (FR-04)
def test_create_view_edit_delete(alice: TestClient):
    entry_id = create(alice)
    page = alice.get(f"/vault/{entry_id}?saved=1")
    assert page.status_code == 200 and "Entry saved." in page.text
    assert ENTRY["password"] in page.text and ENTRY["username"] in page.text

    response = post(
        alice,
        f"/vault/{entry_id}/edit",
        {**ENTRY, "password": "Changed-Password-43"},
        form_page=f"/vault/{entry_id}/edit",
    )
    assert response.status_code == 303
    assert "Changed-Password-43" in alice.get(f"/vault/{entry_id}").text

    response = post(alice, f"/vault/{entry_id}/delete", {}, form_page=f"/vault/{entry_id}")
    assert response.status_code == 303 and response.headers["location"] == "/vault"
    assert alice.get(f"/vault/{entry_id}").status_code == 404


def test_list_and_search(alice: TestClient):
    create(alice)
    create(alice, title="Bank", url="https://bank.example", username="alice", tags="money")
    listing = alice.get("/vault").text
    assert "University mail" in listing and "Bank" in listing
    assert ENTRY["password"] not in listing  # passwords are never shown in the list
    found = alice.get("/vault", params={"q": "MONEY"}).text
    assert "Bank" in found and "University mail" not in found
    assert "No entry matches" in alice.get("/vault", params={"q": "nothing"}).text


def test_invalid_entries_are_refused_with_a_message(alice: TestClient):
    response = post(alice, "/vault/new", {**ENTRY, "url": "javascript:alert(1)"})
    assert response.status_code == 400 and "web address" in response.text
    response = post(alice, "/vault/new", {**ENTRY, "title": " "})
    assert response.status_code == 400 and "title is required" in response.text


def test_user_input_is_escaped_in_the_pages(alice: TestClient):
    entry_id = create(alice, title="<script>alert(1)</script>", notes="<img src=x onerror=1>")
    page = alice.get(f"/vault/{entry_id}").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page
    assert "<img src=x" not in page


# ------------------------------------------------------------------ QAS-1
def test_database_rows_contain_no_plaintext(app: FastAPI, alice: TestClient):
    create(alice)
    with app.state.session_factory() as db:
        row = db.scalars(select(VaultEntryRow)).one()
    raw = b"".join(getattr(row, f"{name}_enc") for name in FIELDS)
    for value in ENTRY.values():
        for word in value.split():
            assert word.encode() not in raw


# ------------------------------------------------------------------ QAS-3
def test_ownership_matrix_every_endpoint_returns_404_for_foreign_entries(
    app: FastAPI, alice: TestClient, totp_clock: FakeClock
):
    """Every vault endpoint x (Bob's entry, a random id): 404 and no foreign data."""
    alice_entry = create(alice)
    bob = new_client(app)
    sign_up(bob, totp_clock, "bob")
    token = csrf(bob, "/vault")
    for target in (alice_entry, str(uuid4())):
        requests = [
            bob.get(f"/vault/{target}"),
            bob.get(f"/vault/{target}/edit"),
            bob.post(f"/vault/{target}/edit", data={**ENTRY, "csrf_token": token}),
            bob.post(f"/vault/{target}/delete", data={"csrf_token": token}),
        ]
        for response in requests:
            assert response.status_code == 404, response.request.url
            assert ENTRY["password"] not in response.text
            assert ENTRY["username"] not in response.text
    # Alice's entry is untouched and Bob's vault is empty.
    assert ENTRY["password"] in alice.get(f"/vault/{alice_entry}").text
    assert "Your vault is empty" in bob.get("/vault").text
    with app.state.session_factory() as db:
        denied = db.scalars(
            select(AuditRecordRow).where(AuditRecordRow.event == "AccessDenied")
        ).all()
    assert len(denied) == 8  # every refused access is in Bob's security log


def test_malformed_ids_give_404(alice: TestClient):
    assert alice.get("/vault/not-a-uuid").status_code == 404


def test_vault_pages_require_full_authentication(app: FastAPI):
    response = new_client(app).get("/vault/new", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_viewing_an_entry_is_recorded_in_the_security_log(alice: TestClient):
    entry_id = create(alice)
    alice.get(f"/vault/{entry_id}")
    log = alice.get("/log").text
    assert "Vault entry viewed" in log and "Vault entry created" in log
