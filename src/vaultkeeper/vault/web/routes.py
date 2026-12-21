"""Pages of the vault feature (FR-04): list and search, create, view, edit, delete."""

from __future__ import annotations

from uuid import UUID

from fastapi import Depends, Form, Query, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.crypto.wiring import get_key_manager
from vaultkeeper.core.db import get_db
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.wiring import get_event_bus
from vaultkeeper.core.security.context import RequestContext
from vaultkeeper.core.security.pipeline import PROTECTED, get_security_context, secured_router
from vaultkeeper.core.web.templating import render
from vaultkeeper.vault.data.stack import Origin, SqlRepositoryFactory
from vaultkeeper.vault.domain.entries import LIMITS, EntryDraft
from vaultkeeper.vault.services import EntryNotFound, InvalidEntry, VaultService

router = secured_router(PROTECTED)


def get_vault_service(
    db: Session = Depends(get_db),
    bus: SecurityEventBus = Depends(get_event_bus),
    keys: KeyManager = Depends(get_key_manager),
    ctx: RequestContext = Depends(get_security_context),
) -> VaultService:
    """Composition per request: the Factory Method builds the protected stack."""
    principal = ctx.principal
    if principal is None:  # pragma: no cover - the chain guarantees a principal
        raise HTTPException(403)
    origin = Origin(principal, ctx.client_ip, ctx.user_agent)
    repository = SqlRepositoryFactory(db, keys, bus).create(origin)
    return VaultService(db, repository, principal)


def _entry_id(raw: str) -> UUID:
    try:
        return UUID(raw)
    except ValueError:
        raise HTTPException(404) from None


def _not_found() -> HTTPException:
    # Same answer for a missing entry and for another user's entry (QAS-3).
    return HTTPException(404)


def _redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303)


def _form_page(
    request: Request,
    *,
    action: str,
    heading: str,
    values: dict[str, str],
    error: str | None = None,
    entry_id: UUID | None = None,
) -> Response:
    context = {
        "action": action,
        "heading": heading,
        "values": values,
        "limits": LIMITS,
        "entry_id": entry_id,
        "messages": [{"level": "error", "text": error}] if error else [],
    }
    return render(request, "vault/form.html", context, status_code=400 if error else 200)


# ---------------------------------------------------------------- list and search
@router.get("/vault")
def vault_index(
    request: Request,
    q: str = Query("", max_length=100),
    service: VaultService = Depends(get_vault_service),
):
    entries = service.list_entries(q)
    return render(request, "vault/index.html", {"entries": entries, "q": q})


# ---------------------------------------------------------------- health report (FR-09)
@router.get("/vault/health")
def password_health(request: Request, service: VaultService = Depends(get_vault_service)):
    return render(request, "vault/health.html", {"report": service.health_report()})


# ---------------------------------------------------------------- create
@router.get("/vault/new")
def new_entry_page(request: Request):
    values = {name: "" for name in LIMITS}
    return _form_page(request, action="/vault/new", heading="New entry", values=values)


@router.post("/vault/new/from-generator")
def new_entry_from_generator(request: Request, password: str = Form("", max_length=1000)):
    """FR-05: open the new-entry form with the generated password (sent by POST,
    so that it never appears in a URL, the browser history or a server log)."""
    values = {name: "" for name in LIMITS} | {"password": password}
    return _form_page(request, action="/vault/new", heading="New entry", values=values)


@router.post("/vault/new")
def create_entry(
    request: Request,
    title: str = Form(""),
    url: str = Form(""),
    username: str = Form(""),
    password: str = Form(""),
    notes: str = Form(""),
    tags: str = Form(""),
    service: VaultService = Depends(get_vault_service),
):
    values = {
        "title": title,
        "url": url,
        "username": username,
        "password": password,
        "notes": notes,
        "tags": tags,
    }
    try:
        entry = service.create(EntryDraft.parse(**values))
    except InvalidEntry as exc:
        return _form_page(
            request, action="/vault/new", heading="New entry", values=values, error=str(exc)
        )
    return _redirect(f"/vault/{entry.id}?saved=1")


# ---------------------------------------------------------------- view
@router.get("/vault/{entry_id}")
def view_entry(
    request: Request,
    entry_id: str,
    saved: int = Query(0),
    service: VaultService = Depends(get_vault_service),
):
    try:
        entry = service.get(_entry_id(entry_id))
    except EntryNotFound:
        raise _not_found() from None
    messages = [{"level": "success", "text": "Entry saved."}] if saved else []
    return render(request, "vault/detail.html", {"entry": entry, "messages": messages})


# ---------------------------------------------------------------- edit
@router.get("/vault/{entry_id}/edit")
def edit_entry_page(
    request: Request, entry_id: str, service: VaultService = Depends(get_vault_service)
):
    try:
        entry = service.get(_entry_id(entry_id))
    except EntryNotFound:
        raise _not_found() from None
    values = {name: entry.text(name) for name in LIMITS}
    return _form_page(
        request,
        action=f"/vault/{entry.id}/edit",
        heading="Edit entry",
        values=values,
        entry_id=entry.id,
    )


@router.post("/vault/{entry_id}/edit")
def update_entry(
    request: Request,
    entry_id: str,
    title: str = Form(""),
    url: str = Form(""),
    username: str = Form(""),
    password: str = Form(""),
    notes: str = Form(""),
    tags: str = Form(""),
    service: VaultService = Depends(get_vault_service),
):
    uid = _entry_id(entry_id)
    values = {
        "title": title,
        "url": url,
        "username": username,
        "password": password,
        "notes": notes,
        "tags": tags,
    }
    try:
        service.update(uid, EntryDraft.parse(**values))
    except InvalidEntry as exc:
        return _form_page(
            request,
            action=f"/vault/{uid}/edit",
            heading="Edit entry",
            values=values,
            error=str(exc),
            entry_id=uid,
        )
    except EntryNotFound:
        raise _not_found() from None
    return _redirect(f"/vault/{uid}?saved=1")


# ---------------------------------------------------------------- delete
@router.post("/vault/{entry_id}/delete")
def delete_entry(entry_id: str, service: VaultService = Depends(get_vault_service)):
    try:
        service.delete(_entry_id(entry_id))
    except EntryNotFound:
        raise _not_found() from None
    return _redirect("/vault")
