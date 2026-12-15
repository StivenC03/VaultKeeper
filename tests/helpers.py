"""Helpers to drive the web flows in the integration tests."""

from __future__ import annotations

import re

import pyotp
from fastapi.testclient import TestClient

from tests.conftest import FakeClock

PASSWORD = "correct horse battery staple"
CSRF_RE = re.compile(r'name="csrf_token" value="([0-9a-f]+)"')
SEED_RE = re.compile(r'id="totp-seed">([A-Z2-7 ]+)<')
CODES_RE = re.compile(r"<li>([a-z0-9]{5}-[a-z0-9]{5})</li>")


def csrf(client: TestClient, path: str) -> str:
    match = CSRF_RE.search(client.get(path).text)
    assert match, f"no CSRF token on {path}"
    return match.group(1)


def post(client: TestClient, path: str, data: dict[str, str], form_page: str | None = None):
    token = csrf(client, form_page or path)
    return client.post(path, data={**data, "csrf_token": token}, follow_redirects=False)


def register(client: TestClient, username: str = "alice", password: str = PASSWORD):
    return post(
        client,
        "/register",
        {"username": username, "password": password, "confirmation": password},
    )


def seed_from_setup_page(client: TestClient) -> str:
    match = SEED_RE.search(client.get("/2fa/setup").text)
    assert match, "no TOTP seed on the setup page"
    return match.group(1).replace(" ", "")


def code(seed: str, clock: FakeClock) -> str:
    return pyotp.TOTP(seed).at(clock())


def enrol(client: TestClient, clock: FakeClock) -> tuple[str, list[str]]:
    """Complete the TOTP enrolment; returns the seed and the recovery codes."""
    seed = seed_from_setup_page(client)
    response = post(client, "/2fa/setup", {"code": code(seed, clock)})
    assert response.status_code == 200, response.text
    codes = CODES_RE.findall(response.text)
    assert len(codes) == 10
    return seed, codes


def sign_up(client: TestClient, clock: FakeClock, username: str = "alice"):
    assert register(client, username).status_code == 303
    return enrol(client, clock)


def login(client: TestClient, username: str = "alice", password: str = PASSWORD):
    return post(client, "/login", {"username": username, "password": password})


def second_factor(client: TestClient, seed: str, clock: FakeClock):
    return post(client, "/2fa", {"code": code(seed, clock)})
