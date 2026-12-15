"""Password hashing: Strategy (PasswordHasher) and Adapter (Argon2idHasher).

``Argon2idHasher`` plays two roles: towards AuthService it is a concrete
strategy, towards argon2-cffi it is an object adapter that adds the pepper,
fixes the parameters of the AD and turns the library exceptions into booleans.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
from typing import Protocol

from argon2 import PasswordHasher as _Argon2Library
from argon2 import Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from vaultkeeper.core.crypto.keys import derive_key


class PasswordHasher(Protocol):
    """Strategy / Target interface used by the authentication services."""

    def hash(self, password: str) -> str: ...

    def verify(self, password: str, stored: str) -> bool: ...

    def needs_rehash(self, stored: str) -> bool: ...


class Argon2idHasher:
    """Argon2id(HMAC_pepper(password)), m = 64 MiB, t = 3, p = 4 (ADR-0003)."""

    def __init__(
        self,
        pepper: bytes,
        memory_cost_kib: int = 64 * 1024,
        time_cost: int = 3,
        parallelism: int = 4,
        max_concurrent: int = 4,
    ) -> None:
        self._pepper_key = derive_key(pepper, "vaultkeeper/password-pepper/v1")
        self._ph = _Argon2Library(  # adaptee
            time_cost=time_cost,
            memory_cost=memory_cost_kib,
            parallelism=parallelism,
            hash_len=32,
            salt_len=16,
            type=Type.ID,
        )
        # Bounded pool: at most N hashes (N x 64 MiB) at the same time (AD, Section 4.4).
        self._slots = threading.BoundedSemaphore(max_concurrent)

    def _peppered(self, password: str) -> bytes:
        return hmac.new(self._pepper_key, password.encode("utf-8"), hashlib.sha256).digest()

    def hash(self, password: str) -> str:
        with self._slots:
            return self._ph.hash(self._peppered(password))

    def verify(self, password: str, stored: str) -> bool:
        with self._slots:
            try:
                return self._ph.verify(stored, self._peppered(password))
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                return False

    def needs_rehash(self, stored: str) -> bool:
        try:
            return self._ph.check_needs_rehash(stored)
        except InvalidHashError:
            return True


class FastTestHasher:
    """Cheap hasher for the test suite only (Argon2id with 64 MiB would be too slow)."""

    PREFIX = "test$"

    def hash(self, password: str) -> str:
        salt = secrets.token_hex(8)
        digest = hashlib.sha256((salt + password).encode()).hexdigest()
        return f"{self.PREFIX}{salt}${digest}"

    def verify(self, password: str, stored: str) -> bool:
        try:
            _, salt, digest = stored.split("$")
        except ValueError:
            return False
        expected = hashlib.sha256((salt + password).encode()).hexdigest()
        return hmac.compare_digest(expected, digest)

    def needs_rehash(self, stored: str) -> bool:
        return not stored.startswith(self.PREFIX)
