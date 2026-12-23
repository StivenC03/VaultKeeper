"""Minimal browser-like client of VaultKeeper used by the validation scripts.

It speaks to the HTML forms exactly as a browser does: it reads the CSRF token
from the hidden field, posts the forms and follows the session cookie.
Needs only `requests` and `pyotp` (used on the host and in the client image).
"""

from __future__ import annotations

import html
import re
import time
import warnings

import pyotp
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
warnings.filterwarnings("ignore", message="Unverified HTTPS request")

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
SEED_RE = re.compile(r'id="totp-seed">([^<]+)<')
LOCKED_TEXT = "temporarily locked"
STRONG_PASSWORD = "Validation-Run-Correct-Horse-2026!"


class Client:
    def __init__(self, base_url: str, user_agent: str = "vk-validation") -> None:
        self.base = base_url.rstrip("/")
        self.http = requests.Session()
        self.http.verify = False  # self-signed certificate of the test stack
        self.http.headers["User-Agent"] = user_agent

    # ------------------------------------------------------------- primitives
    def get(self, path: str, **kw) -> requests.Response:
        return self.http.get(self.base + path, allow_redirects=False, timeout=60, **kw)

    def post(self, path: str, data: dict, **kw) -> requests.Response:
        return self.http.post(self.base + path, data=data, allow_redirects=False, timeout=60, **kw)

    @staticmethod
    def csrf(page: requests.Response) -> str:
        match = CSRF_RE.search(page.text)
        if not match:
            raise RuntimeError(f"no CSRF token in {page.url} ({page.status_code})")
        return html.unescape(match.group(1))

    def form(self, path: str, page_path: str | None = None, **fields: str) -> requests.Response:
        """GET the page that holds the form, then POST it with its CSRF token."""
        token = self.csrf(self.get(page_path or path))
        return self.post(path, {"csrf_token": token, **fields})

    # ------------------------------------------------------------- flows
    def register(self, username: str, password: str = STRONG_PASSWORD) -> str:
        """Registers and enrols TOTP; returns the base32 seed."""
        r = self.form("/register", username=username, password=password, confirmation=password)
        if r.status_code != 303:
            raise RuntimeError(f"register {username}: {r.status_code} {r.text[:200]}")
        page = self.get("/2fa/setup")
        seed = SEED_RE.search(page.text).group(1).replace(" ", "").strip()
        token = self.csrf(page)
        r = self.post("/2fa/setup", {"csrf_token": token, "code": pyotp.TOTP(seed).now()})
        if r.status_code != 200 or "recovery" not in r.text.lower():
            raise RuntimeError(f"enrolment {username}: {r.status_code}")
        return seed

    def login_password(self, username: str, password: str, token: str | None = None) -> requests.Response:
        token = token or self.csrf(self.get("/login"))
        return self.post("/login", {"csrf_token": token, "username": username, "password": password})

    def second_factor(self, seed: str) -> requests.Response:
        page = self.get("/2fa")
        return self.post("/2fa", {"csrf_token": self.csrf(page), "code": pyotp.TOTP(seed).now()})

    def login(self, username: str, seed: str, password: str = STRONG_PASSWORD) -> bool:
        r = self.login_password(username, password)
        if r.status_code != 303:
            return False
        return self.second_factor(seed).status_code == 303

    def logout(self) -> None:
        page = self.get("/vault")
        if page.status_code == 200:
            self.post("/logout", {"csrf_token": self.csrf(page)})

    def new_entry(self, title: str, password: str, notes: str = "", token: str | None = None) -> requests.Response:
        token = token or self.csrf(self.get("/vault/new"))
        return self.post("/vault/new", {
            "csrf_token": token, "title": title, "url": "https://example.test",
            "username": "someone", "password": password, "notes": notes, "tags": "validation",
        })


def wait_next_totp_step(margin: float = 1.0) -> None:
    """Sleep until a new 30-second TOTP step starts (codes cannot be replayed)."""
    remaining = 30 - (time.time() % 30)
    time.sleep(remaining + margin)
