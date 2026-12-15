"""Pages of the vault feature (placeholder until the encrypted vault is implemented)."""

from __future__ import annotations

from fastapi import Request

from vaultkeeper.core.security.pipeline import PROTECTED, secured_router
from vaultkeeper.core.web.templating import render

router = secured_router(PROTECTED)


@router.get("/vault")
def vault_index(request: Request):
    return render(request, "vault/index.html")
