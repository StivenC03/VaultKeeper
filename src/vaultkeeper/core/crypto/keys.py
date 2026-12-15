"""Small key-derivation helpers built on audited primitives (no custom crypto)."""

from __future__ import annotations

import hashlib
import hmac

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_key(master: bytes, purpose: str, length: int = 32) -> bytes:
    """Derive an independent sub-key for ``purpose`` with HKDF-SHA256 (RFC 5869).

    Used to obtain, from one secret, keys that never collide across purposes
    (e.g. the CSRF signing key from the pepper).
    """
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=purpose.encode()).derive(
        master
    )


def hmac_sha256(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()
