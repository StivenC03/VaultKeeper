"""Per-request KeyManager (the wrapped-key store is bound to the request's session).

The composition root sets ``app.state.key_manager_factory``; features obtain the
KeyManager through this dependency without knowing where wrapped keys live.
"""

from __future__ import annotations

from collections.abc import Callable

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.db import get_db

KeyManagerFactory = Callable[[Session], KeyManager]


def get_key_manager(request: Request, db: Session = Depends(get_db)) -> KeyManager:
    factory: KeyManagerFactory = request.app.state.key_manager_factory
    return factory(db)
