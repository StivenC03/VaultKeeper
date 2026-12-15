"""Security log page (FR-06) and in-app notifications (FR-11)."""

from __future__ import annotations

from fastapi import Depends, Query, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from vaultkeeper.audit.services import AuditService
from vaultkeeper.core.config import Settings
from vaultkeeper.core.db import get_db
from vaultkeeper.core.security.context import RequestContext
from vaultkeeper.core.security.pipeline import PROTECTED, get_security_context, secured_router
from vaultkeeper.core.web.templating import render

router = secured_router(PROTECTED)


def get_audit_service(request: Request, db: Session = Depends(get_db)) -> AuditService:
    settings: Settings = request.app.state.settings
    return AuditService(db, settings.secrets.audit_mac_key)


@router.get("/log")
def security_log(
    request: Request,
    page: int = Query(1, ge=1, le=100_000),
    ctx: RequestContext = Depends(get_security_context),
    audit: AuditService = Depends(get_audit_service),
):
    user_id = ctx.principal
    if user_id is None:  # pragma: no cover - the chain guarantees a principal
        return RedirectResponse("/login", status_code=303)
    context = {
        "log": audit.security_log(user_id, page),
        "notifications": audit.unread_notifications(user_id),
    }
    return render(request, "audit/log.html", context)


@router.post("/notifications/dismiss")
def dismiss_notifications(
    ctx: RequestContext = Depends(get_security_context),
    audit: AuditService = Depends(get_audit_service),
):
    if ctx.principal is not None:
        audit.dismiss_notifications(ctx.principal)
    return RedirectResponse("/log", status_code=303)
