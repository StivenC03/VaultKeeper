"""Public pages that belong to no feature: landing page and health check."""

from __future__ import annotations

from fastapi import Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import text
from sqlalchemy.orm import Session

from vaultkeeper.core.db import get_db
from vaultkeeper.core.security.pipeline import PUBLIC, secured_router
from vaultkeeper.core.web.templating import render

router = secured_router(PUBLIC)


@router.get("/", include_in_schema=False)
def home(request: Request) -> Response:
    return render(request, "public/home.html")


@router.get("/health", include_in_schema=False)
def health(db: Session = Depends(get_db)) -> Response:
    """Used by the Docker health check: the app is up and the database answers."""
    db.execute(text("SELECT 1"))
    return JSONResponse({"status": "ok"})
