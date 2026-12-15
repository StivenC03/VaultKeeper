"""Server-side rendering with Jinja2 (auto-escaping on, strict CSP-friendly)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi.templating import Jinja2Templates
from starlette.requests import Request
from starlette.responses import Response

from vaultkeeper.core.security.csrf import CSRF_FIELD, CsrfProtector

TEMPLATES_DIR = Path(__file__).resolve().parent.parent.parent / "templates"


def _common_context(request: Request) -> dict[str, Any]:
    protector: CsrfProtector = request.app.state.csrf
    seed = getattr(request.state, "csrf_seed", None)
    ctx = getattr(request.state, "security", None)
    session = ctx.session if ctx is not None else None
    return {
        "csrf_field": CSRF_FIELD,
        "csrf_token": protector.token_for(seed) if seed else "",
        "session": session,
        "signed_in": bool(session and session.second_factor_ok),
    }


templates = Jinja2Templates(directory=TEMPLATES_DIR, context_processors=[_common_context])
templates.env.autoescape = True


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> Response:
    return templates.TemplateResponse(request, name, context or {}, status_code=status_code)
