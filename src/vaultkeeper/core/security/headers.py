"""HTTP middleware: security headers and the CSRF seed cookie."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from starlette.requests import Request
from starlette.responses import Response

from vaultkeeper.core.security.csrf import CSRF_COOKIE, CsrfProtector
from vaultkeeper.core.security.sessions import SESSION_COOKIE

SECURITY_HEADERS = {
    # Strict CSP: no inline scripts or styles, nothing loaded from other origins.
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

CallNext = Callable[[Request], Awaitable[Response]]


def security_middleware(
    protector: CsrfProtector, secure_cookies: bool
) -> Callable[[Request, CallNext], Awaitable[Response]]:
    async def middleware(request: Request, call_next: CallNext) -> Response:
        seed = request.cookies.get(CSRF_COOKIE)
        new_seed = None
        if not seed:
            new_seed = seed = protector.new_seed()
        request.state.csrf_seed = seed

        response = await call_next(request)

        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if not request.url.path.startswith("/static/"):
            # Pages may show secrets: never store them in any cache (AD, Figure 5).
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        # A handler may have rotated the seed (e.g. at login): do not overwrite it.
        rotated = getattr(request.state, "csrf_seed_rotated", False)
        if new_seed and not rotated:
            set_csrf_cookie(response, new_seed, secure_cookies)
        return response

    return middleware


def set_csrf_cookie(response: Response, seed: str, secure: bool) -> None:
    response.set_cookie(
        CSRF_COOKIE, seed, httponly=True, secure=secure, samesite="strict", path="/"
    )


def set_session_cookie(response: Response, token: str, secure: bool, max_age: int) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )


def clear_session_cookie(response: Response, secure: bool) -> None:
    response.delete_cookie(
        SESSION_COOKIE, path="/", secure=secure, httponly=True, samesite="strict"
    )


def rotate_csrf_seed(
    request: Request, response: Response, protector: CsrfProtector, secure: bool
) -> None:
    """New CSRF seed when the authentication state changes (prevents fixation)."""
    seed = protector.new_seed()
    request.state.csrf_seed = seed
    request.state.csrf_seed_rotated = True
    set_csrf_cookie(response, seed, secure)
