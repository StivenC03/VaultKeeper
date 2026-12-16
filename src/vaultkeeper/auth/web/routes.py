"""Pages of the auth feature: register, login, second factor, recovery, logout."""

from __future__ import annotations

import base64

import qrcode
import qrcode.image.svg
from fastapi import Depends, Form, Request
from fastapi.responses import RedirectResponse, Response

from vaultkeeper.auth.domain.policies import MIN_PASSWORD_LENGTH, PolicyViolation
from vaultkeeper.auth.services import AuthService, TwoFactorService
from vaultkeeper.auth.services.auth_service import LOCKED_ERROR
from vaultkeeper.auth.services.factories import get_auth_service, get_two_factor_service
from vaultkeeper.core.config import Settings
from vaultkeeper.core.security.context import RequestContext
from vaultkeeper.core.security.headers import (
    clear_session_cookie,
    rotate_csrf_seed,
    set_session_cookie,
)
from vaultkeeper.core.security.pipeline import (
    LOGIN,
    SECOND_FACTOR,
    get_security_context,
    secured_router,
)
from vaultkeeper.core.web.templating import render

#: First page after a complete login.
HOME = "/vault"

public = secured_router(LOGIN)
second_factor = secured_router(SECOND_FACTOR)


# ---------------------------------------------------------------- helpers
def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303)


def _error(text: str) -> list[dict[str, str]]:
    return [{"level": "error", "text": text}]


def _start_session(request: Request, response: Response, token: str) -> None:
    settings: Settings = request.app.state.settings
    set_session_cookie(
        response, token, settings.cookie_secure, settings.session_absolute_hours * 3600
    )
    rotate_csrf_seed(request, response, request.app.state.csrf, settings.cookie_secure)


def _qr_data_uri(uri: str) -> str:
    image = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
    svg = image.to_string(encoding="unicode")
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()


def _after_first_factor(totp_enrolled: bool) -> str:
    return "/2fa" if totp_enrolled else "/2fa/setup"


# ---------------------------------------------------------------- register (FR-01)
@public.get("/register")
def register_page(request: Request, ctx: RequestContext = Depends(get_security_context)):
    if ctx.second_factor_ok:
        return _redirect(HOME)
    return render(request, "auth/register.html", {"min_length": MIN_PASSWORD_LENGTH})


@public.post("/register")
def register(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    confirmation: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    auth: AuthService = Depends(get_auth_service),
):
    try:
        _, token = auth.register(
            username, password, confirmation, ip=ctx.client_ip, user_agent=ctx.user_agent
        )
    except PolicyViolation as exc:
        context = {
            "min_length": MIN_PASSWORD_LENGTH,
            "username": username,
            "messages": _error(str(exc)),
        }
        return render(request, "auth/register.html", context, status_code=400)
    response = _redirect("/2fa/setup")
    _start_session(request, response, token)
    return response


# ---------------------------------------------------------------- login (FR-02)
@public.get("/login")
def login_page(request: Request, ctx: RequestContext = Depends(get_security_context)):
    if ctx.second_factor_ok:
        return _redirect(HOME)
    return render(request, "auth/login.html")


@public.post("/login")
def login(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    auth: AuthService = Depends(get_auth_service),
):
    result = auth.login(username, password, ip=ctx.client_ip, user_agent=ctx.user_agent)
    if not result.ok or result.token is None:
        context = {"username": username, "messages": _error(result.error or "Login failed.")}
        return render(request, "auth/login.html", context, status_code=401)
    response = _redirect(_after_first_factor(result.totp_enrolled))
    _start_session(request, response, result.token)
    return response


# ---------------------------------------------------------------- second factor
@second_factor.get("/2fa")
def two_factor_page(request: Request, ctx: RequestContext = Depends(get_security_context)):
    session = ctx.session
    if session is None or session.second_factor_ok:
        return _redirect(HOME)
    if not session.totp_enrolled:
        return _redirect("/2fa/setup")
    return render(request, "auth/two_factor.html")


@second_factor.post("/2fa")
def two_factor(
    request: Request,
    code: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    auth: AuthService = Depends(get_auth_service),
    two_factor_service: TwoFactorService = Depends(get_two_factor_service),
):
    session = ctx.session
    if session is None or session.second_factor_ok:
        return _redirect(HOME)
    if not two_factor_service.verify(
        session.user_id, code, ip=ctx.client_ip, user_agent=ctx.user_agent
    ):
        text = (
            LOCKED_ERROR
            if two_factor_service.account_locked(session.user_id)
            else "The code is not valid. Check your authenticator app."
        )
        return render(request, "auth/two_factor.html", {"messages": _error(text)}, 401)
    token = auth.complete_second_factor(
        session.session_id, ip=ctx.client_ip, user_agent=ctx.user_agent
    )
    response = _redirect(HOME)
    _start_session(request, response, token)
    return response


# ---------------------------------------------------------------- enrolment (FR-02, FR-03)
def _setup_page(
    request: Request,
    service: TwoFactorService,
    ctx: RequestContext,
    messages: list[dict[str, str]] | None = None,
    status_code: int = 200,
) -> Response:
    if ctx.session is None:  # the SessionHandler of this group guarantees a session
        return _redirect("/login")
    try:
        enrolment = service.start_enrolment(ctx.session.user_id, ctx.session.session_id)
    except PolicyViolation as exc:
        context = {"messages": _error(str(exc))}
        return render(request, "auth/recovery.html", context, status_code=403)
    context = {
        "qr": _qr_data_uri(enrolment.provisioning_uri),
        "seed": " ".join(enrolment.seed[i : i + 4] for i in range(0, len(enrolment.seed), 4)),
        "messages": messages or [],
    }
    return render(request, "auth/two_factor_setup.html", context, status_code=status_code)


@second_factor.get("/2fa/setup")
def setup_page(
    request: Request,
    ctx: RequestContext = Depends(get_security_context),
    service: TwoFactorService = Depends(get_two_factor_service),
):
    if ctx.session is None or ctx.session.totp_enrolled:
        return _redirect(HOME if ctx.second_factor_ok else "/2fa")
    return _setup_page(request, service, ctx)


@second_factor.post("/2fa/setup")
def setup(
    request: Request,
    code: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    auth: AuthService = Depends(get_auth_service),
    service: TwoFactorService = Depends(get_two_factor_service),
):
    session = ctx.session
    if session is None or session.totp_enrolled:
        return _redirect(HOME if ctx.second_factor_ok else "/2fa")
    try:
        codes = service.confirm_enrolment(
            session.user_id,
            session.session_id,
            code,
            ip=ctx.client_ip,
            user_agent=ctx.user_agent,
        )
    except PolicyViolation as exc:
        return render(request, "auth/recovery.html", {"messages": _error(str(exc))}, 403)
    if codes is None:
        return _setup_page(
            request,
            service,
            ctx,
            _error("The code is not valid. Scan the QR code and retry."),
            status_code=400,
        )
    token = auth.complete_second_factor(
        session.session_id, ip=ctx.client_ip, user_agent=ctx.user_agent
    )
    # The recovery codes are shown exactly once, in this response.
    response = render(request, "auth/recovery_codes.html", {"codes": codes.codes, "home": HOME})
    _start_session(request, response, token)
    return response


# ---------------------------------------------------------------- recovery (FR-03)
@second_factor.get("/2fa/recovery")
def recovery_page(request: Request, ctx: RequestContext = Depends(get_security_context)):
    if ctx.second_factor_ok:
        return _redirect(HOME)
    return render(request, "auth/recovery.html")


@second_factor.post("/2fa/recovery")
def recovery(
    request: Request,
    code: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    service: TwoFactorService = Depends(get_two_factor_service),
):
    session = ctx.session
    if session is None or session.second_factor_ok:
        return _redirect(HOME)
    if not service.use_recovery_code(
        session.user_id, session.session_id, code, ip=ctx.client_ip, user_agent=ctx.user_agent
    ):
        text = (
            LOCKED_ERROR
            if service.account_locked(session.user_id)
            else "The recovery code is not valid or was already used."
        )
        context = {"messages": _error(text)}
        return render(request, "auth/recovery.html", context, status_code=401)
    # A recovery code replaces the TOTP once: a new authenticator must be enrolled now.
    return _redirect("/2fa/setup")


# ---------------------------------------------------------------- logout
@second_factor.post("/logout")
def logout(
    request: Request,
    ctx: RequestContext = Depends(get_security_context),
    auth: AuthService = Depends(get_auth_service),
):
    if ctx.session is not None:
        auth.logout(
            ctx.session.session_id,
            ctx.session.user_id,
            ip=ctx.client_ip,
            user_agent=ctx.user_agent,
        )
    settings: Settings = request.app.state.settings
    response = _redirect("/login")
    clear_session_cookie(response, settings.cookie_secure)
    rotate_csrf_seed(request, response, request.app.state.csrf, settings.cookie_secure)
    return response
