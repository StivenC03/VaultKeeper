"""Shared fixtures: an application on in-memory SQLite with fresh random secrets."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from vaultkeeper.app import create_app
from vaultkeeper.core.config import Secrets, Settings
from vaultkeeper.core.crypto.hashing import FastTestHasher
from vaultkeeper.core.crypto.totp import PyOtpVerifier
from vaultkeeper.models import metadata


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url="sqlite+pysqlite:///:memory:",
        secrets=Secrets.generate(),
        environment="test",
    )


class FakeClock:
    """Controllable time for TOTP codes (each test moves it forward explicitly)."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float = 30) -> None:
        self.now += seconds


@pytest.fixture
def totp_clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def app(settings: Settings, totp_clock: FakeClock) -> FastAPI:
    application = create_app(settings)
    metadata.create_all(application.state.engine)
    # Argon2id with 64 MiB per hash is right in production but too slow for tests.
    application.state.password_hasher = FastTestHasher()
    application.state.totp_verifier = PyOtpVerifier(clock=totp_clock)
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, base_url="https://testserver") as test_client:
        yield test_client


def make_request(
    method: str = "GET",
    path: str = "/",
    cookies: dict[str, str] | None = None,
    client_ip: str = "203.0.113.7",
) -> Request:
    """A bare Starlette request, for unit tests of the security handlers."""
    cookie_header = "; ".join(f"{k}={v}" for k, v in (cookies or {}).items())
    headers = [(b"user-agent", b"pytest")]
    if cookie_header:
        headers.append((b"cookie", cookie_header.encode()))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": headers,
        "client": (client_ip, 50000),
        "server": ("testserver", 443),
        "scheme": "https",
    }
    return Request(scope)
