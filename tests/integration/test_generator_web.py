"""Integration tests of the generator page and of saving a generated password (FR-05)."""

from __future__ import annotations

import html
import re

from fastapi.testclient import TestClient

from tests.conftest import FakeClock
from tests.helpers import post, sign_up

VALUE_RE = re.compile(r'id="generated" type="text" value="([^"]+)"')


def generated(page: str) -> str:
    match = VALUE_RE.search(page)
    assert match, "no generated password on the page"
    # The value is HTML-escaped in the page (e.g. "&" -> "&amp;"): decode it.
    return html.unescape(match.group(1))


def test_generator_page_shows_a_password_and_its_strength(
    client: TestClient, totp_clock: FakeClock
):
    sign_up(client, totp_clock)
    page = client.get("/generator")
    assert page.status_code == 200
    assert len(generated(page.text)) == 20
    assert "bits of entropy" in page.text and "Average time to find it" in page.text
    assert page.headers["cache-control"] == "no-store"


def test_options_are_applied(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    page = client.get(
        "/generator",
        params={"kind": "characters", "submitted": "true", "length": "32", "digits": "true"},
    )
    value = generated(page.text)
    assert len(value) == 32 and value.isdigit()
    phrase = generated(
        client.get(
            "/generator",
            params={"kind": "passphrase", "submitted": "true", "words": "7", "separator": "dot"},
        ).text
    )
    assert phrase.count(".") == 6


def test_invalid_options_show_a_message(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    page = client.get("/generator", params={"submitted": "true", "length": "200"})
    assert page.status_code == 200 and "between 8 and 128" in page.text
    assert not VALUE_RE.search(page.text)


def test_generated_password_can_be_saved_in_a_new_entry(client: TestClient, totp_clock: FakeClock):
    sign_up(client, totp_clock)
    # A passphrase has no characters that HTML escapes, which keeps the checks simple.
    value = generated(client.get("/generator", params={"kind": "passphrase"}).text)
    form = post(client, "/vault/new/from-generator", {"password": value}, form_page="/generator")
    assert form.status_code == 200 and "New entry" in form.text
    assert f'value="{value}"' in form.text  # the new-entry form is pre-filled
    saved = post(client, "/vault/new", {"title": "Forum", "password": value})
    assert saved.status_code == 303
    assert value in client.get(saved.headers["location"]).text


def test_generator_requires_full_authentication(app):
    response = TestClient(app, base_url="https://testserver").get(
        "/generator", follow_redirects=False
    )
    assert response.status_code == 303 and response.headers["location"] == "/login"
