"""Account page: master password change (FR-07) and active sessions (FR-10)."""

from __future__ import annotations

from uuid import UUID

from fastapi import Depends, Form, Query, Request
from fastapi.responses import RedirectResponse, Response
from starlette.exceptions import HTTPException

from vaultkeeper.account.services import AccountService, PasswordChangeRefused
from vaultkeeper.auth.services import MIN_PASSWORD_LENGTH, AuthService, TwoFactorService
from vaultkeeper.auth.services.factories import get_auth_service, get_two_factor_service
from vaultkeeper.core.security.context import RequestContext
from vaultkeeper.core.security.pipeline import PROTECTED, get_security_context, secured_router
from vaultkeeper.core.web.templating import render

router = secured_router(PROTECTED)

NOTICES = {
    "password": ("success", "Master password changed. Your other sessions were ended."),
    "revoked": ("success", "The session was revoked."),
    "revoked-all": ("success", "All your other sessions were revoked."),
}


def get_account_service(
    auth: AuthService = Depends(get_auth_service),
    two_factor: TwoFactorService = Depends(get_two_factor_service),
) -> AccountService:
    return AccountService(auth, two_factor)


def _ids(ctx: RequestContext) -> tuple[UUID, UUID]:
    if ctx.session is None:  # pragma: no cover - the chain guarantees a session
        raise HTTPException(403)
    return ctx.session.user_id, ctx.session.session_id


def _page(
    request: Request,
    ctx: RequestContext,
    service: AccountService,
    messages: list[dict[str, str]] | None = None,
    status_code: int = 200,
) -> Response:
    user_id, session_id = _ids(ctx)
    context = {
        "account": service.page(user_id, session_id),
        "min_length": MIN_PASSWORD_LENGTH,
        "messages": messages or [],
    }
    return render(request, "account/index.html", context, status_code=status_code)


@router.get("/account")
def account_page(
    request: Request,
    done: str = Query("", max_length=20),
    ctx: RequestContext = Depends(get_security_context),
    service: AccountService = Depends(get_account_service),
):
    notice = NOTICES.get(done)
    messages = [{"level": notice[0], "text": notice[1]}] if notice else []
    return _page(request, ctx, service, messages)


@router.post("/account/password")
def change_password(
    request: Request,
    current: str = Form(""),
    new: str = Form(""),
    confirmation: str = Form(""),
    code: str = Form(""),
    ctx: RequestContext = Depends(get_security_context),
    service: AccountService = Depends(get_account_service),
):
    user_id, session_id = _ids(ctx)
    try:
        service.change_master_password(
            user_id,
            session_id,
            current=current,
            new=new,
            confirmation=confirmation,
            code=code,
            ip=ctx.client_ip,
            user_agent=ctx.user_agent,
        )
    except PasswordChangeRefused as exc:
        return _page(request, ctx, service, [{"level": "error", "text": str(exc)}], 400)
    return RedirectResponse("/account?done=password", status_code=303)


@router.post("/account/sessions/revoke-others")
def revoke_other_sessions(
    ctx: RequestContext = Depends(get_security_context),
    service: AccountService = Depends(get_account_service),
):
    user_id, session_id = _ids(ctx)
    service.revoke_other_sessions(user_id, session_id, ip=ctx.client_ip, user_agent=ctx.user_agent)
    return RedirectResponse("/account?done=revoked-all", status_code=303)


@router.post("/account/sessions/{target}/revoke")
def revoke_session(
    target: str,
    ctx: RequestContext = Depends(get_security_context),
    service: AccountService = Depends(get_account_service),
):
    user_id, session_id = _ids(ctx)
    try:
        target_id = UUID(target)
    except ValueError:
        raise HTTPException(404) from None
    if not service.revoke_session(user_id, target_id, ip=ctx.client_ip, user_agent=ctx.user_agent):
        raise HTTPException(404)  # not one of the user's sessions
    # Revoking the current session is a logout.
    location = "/login" if target_id == session_id else "/account?done=revoked"
    return RedirectResponse(location, status_code=303)
