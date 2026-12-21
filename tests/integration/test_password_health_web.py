"""Integration test of the password health page (FR-09)."""

from __future__ import annotations

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.conftest import FakeClock
from tests.helpers import post, sign_up

STRONG = "tilt-orbit-grassy-mango-velvet-42"


def test_health_page_shows_weak_and_reused_entries(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    for title, password in (("Forum", "password1"), ("Mail", STRONG), ("Cloud", STRONG)):
        post(client, "/vault/new", {"title": title, "password": password})
    page = client.get("/vault/health")
    assert page.status_code == 200
    assert "Weak passwords" in page.text and "Forum" in page.text
    assert "Reused passwords" in page.text and "Cloud</a>, <a" in page.text
    assert STRONG not in page.text and "password1" not in page.text  # never displayed


def test_health_report_covers_only_the_users_own_entries(
    app: FastAPI, client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock, "alice")
    post(client, "/vault/new", {"title": "Alice weak", "password": "123456"})
    bob = TestClient(app, base_url="https://testserver")
    sign_up(bob, totp_clock, "bob")
    page = bob.get("/vault/health").text
    assert "Alice weak" not in page and "Nothing to check yet" in page


def test_health_page_requires_full_authentication(app: FastAPI):
    response = TestClient(app, base_url="https://testserver").get(
        "/vault/health", follow_redirects=False
    )
    assert response.headers["location"] == "/login"
