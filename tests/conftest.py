"""Shared fixtures: an application on in-memory SQLite with fresh random secrets."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request

from vaultkeeper.app import create_app
from vaultkeeper.core.config import Secrets, Settings
from vaultkeeper.models import metadata


@pytest.fixture
def settings() -> Settings:
    return Settings(
        database_url="sqlite+pysqlite:///:memory:",
        secrets=Secrets.generate(),
        environment="test",
    )


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    application = create_app(settings)
    metadata.create_all(application.state.engine)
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
