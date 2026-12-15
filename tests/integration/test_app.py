"""Integration tests of the application skeleton (in-memory SQLite)."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from vaultkeeper.core.security.csrf import CSRF_COOKIE, CSRF_FIELD
from vaultkeeper.core.security.headers import SECURITY_HEADERS
from vaultkeeper.core.security.pipeline import (
    LOGIN,
    PROTECTED,
    SECURITY_GROUP_ATTR,
    secured_router,
)
from vaultkeeper.core.security.ratelimit import SqlRateLimiter


def test_home_page_is_served_with_security_headers(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert "VaultKeeper" in response.text
    for name in SECURITY_HEADERS:
        assert name in response.headers
    assert response.headers["cache-control"] == "no-store"
    assert "'unsafe-inline'" not in response.headers["content-security-policy"]


def test_csrf_cookie_is_httponly_strict_and_secure(client: TestClient):
    cookie = client.get("/").headers["set-cookie"]
    assert cookie.startswith(f"{CSRF_COOKIE}=")
    lowered = cookie.lower()
    assert "httponly" in lowered and "samesite=strict" in lowered and "secure" in lowered


def test_health_checks_the_database(client: TestClient):
    response = client.get("/health")
    assert response.status_code == 200 and response.json() == {"status": "ok"}


def test_unknown_page_renders_the_404_template(client: TestClient):
    response = client.get("/does-not-exist")
    assert response.status_code == 404 and "Page not found" in response.text


def test_every_route_crosses_a_security_chain(app: FastAPI):
    """Fitness function: no route of the application bypasses the pipeline."""
    unprotected = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue  # static files mount
        groups = [
            getattr(dep.call, SECURITY_GROUP_ATTR, None) for dep in route.dependant.dependencies
        ]
        if not any(groups):
            unprotected.append(route.path)
    assert unprotected == []


def _add_test_routes(app: FastAPI) -> None:
    login = secured_router(LOGIN)

    @login.post("/test/form")
    async def form(request: Request) -> dict[str, str]:
        data = await request.form()  # the form parsed by the chain is still readable
        return {"value": str(data.get("value"))}

    protected = secured_router(PROTECTED)

    @protected.get("/test/secret")
    def secret() -> dict[str, str]:  # pragma: no cover - must never run here
        return {"secret": "x"}

    app.include_router(login)
    app.include_router(protected)


def test_post_without_csrf_token_is_refused(app: FastAPI, client: TestClient):
    _add_test_routes(app)
    response = client.post("/test/form", data={"value": "1"})
    assert response.status_code == 403 and "Request refused" in response.text


def test_post_with_csrf_token_reaches_the_route(app: FastAPI, client: TestClient):
    _add_test_routes(app)
    client.get("/")  # receive the CSRF seed cookie
    seed = client.cookies[CSRF_COOKIE]
    token = app.state.csrf.token_for(seed)
    response = client.post("/test/form", data={"value": "42", CSRF_FIELD: token})
    assert response.status_code == 200 and response.json() == {"value": "42"}


def test_protected_route_redirects_anonymous_users_to_login(app: FastAPI, client: TestClient):
    _add_test_routes(app)
    response = client.get("/test/secret", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/login"


def test_sql_rate_limiter_counts_per_window(app: FastAPI):
    now = [1_000_000.0]
    limiter = SqlRateLimiter(app.state.session_factory, clock=lambda: now[0])
    assert all(limiter.hit("login:1.2.3.4", 2, 60) for _ in range(2))
    assert not limiter.hit("login:1.2.3.4", 2, 60)
    assert limiter.hit("login:5.6.7.8", 2, 60)  # other keys are independent
    now[0] += 60  # next window
    assert limiter.hit("login:1.2.3.4", 2, 60)
