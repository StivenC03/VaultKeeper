"""CSRF protection: signed double-submit token.

Every browser receives a random *seed* in an HttpOnly, SameSite=Strict cookie.
Forms carry ``HMAC(csrf_key, seed)`` in a hidden field. A cross-site form can
neither read the cookie nor compute the HMAC without the server key, so a
forged request fails the CsrfHandler. The seed is rotated at login (see the
auth feature) to prevent fixation.
"""

from __future__ import annotations

import hmac
import secrets

from vaultkeeper.core.crypto.keys import derive_key, hmac_sha256

CSRF_COOKIE = "vk_csrf"
CSRF_FIELD = "csrf_token"


class CsrfProtector:
    def __init__(self, pepper: bytes) -> None:
        self._key = derive_key(pepper, "vaultkeeper/csrf/v1")

    @staticmethod
    def new_seed() -> str:
        return secrets.token_urlsafe(32)

    def token_for(self, seed: str) -> str:
        return hmac_sha256(self._key, seed.encode()).hex()

    def verify(self, seed: str | None, token: str | None) -> bool:
        if not seed or not token:
            return False
        return hmac.compare_digest(self.token_for(seed), token)
