"""Envelope encryption (ADR-0002, AD Section 8.6).

* A key-encryption key (KEK) ring is loaded from a Docker secret; several
  versions can coexist, the highest one is current.
* Each user has a random 256-bit data-encryption key (DEK), stored only wrapped
  by a KEK, together with the KEK version.
* Each field is encrypted with AES-256-GCM under the user's DEK, with a fresh
  96-bit nonce and associated data binding it to its context.

Rotating the KEK re-wraps the DEKs without re-encrypting any field.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_BYTES = 12
#: Version of the DEK format, part of the associated data of every field.
DEK_VERSION = 1


class DecryptionError(Exception):
    """Ciphertext altered, wrong key or wrong context (e.g. another user's entry)."""


def seal(key: bytes, plaintext: bytes, associated_data: bytes) -> bytes:
    """AES-256-GCM with a fresh random nonce; returns ``nonce || ciphertext || tag``."""
    nonce = secrets.token_bytes(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)


def open_sealed(key: bytes, sealed: bytes, associated_data: bytes) -> bytes:
    nonce, ciphertext = sealed[:NONCE_BYTES], sealed[NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError("cannot decrypt: data altered or wrong context") from exc


def field_ad(user_id: UUID, context: str, field: str) -> bytes:
    """Associated data of a field: user | object | field | key version."""
    return f"{user_id}|{context}|{field}|dek-v{DEK_VERSION}".encode()


@dataclass(frozen=True, repr=False)
class DataKey:
    user_id: UUID
    material: bytes

    def __repr__(self) -> str:
        return f"DataKey(user_id={self.user_id})"

    def encrypt(self, plaintext: str, context: str, field: str) -> bytes:
        return seal(
            self.material, plaintext.encode("utf-8"), field_ad(self.user_id, context, field)
        )

    def decrypt(self, sealed: bytes, context: str, field: str) -> str:
        return open_sealed(self.material, sealed, field_ad(self.user_id, context, field)).decode(
            "utf-8"
        )


@dataclass(frozen=True)
class WrappedKey:
    kek_version: int
    wrapped: bytes


class WrappedKeyStore(Protocol):
    """Where wrapped DEKs are kept (the users table); implemented by the auth feature."""

    def get_wrapped(self, user_id: UUID) -> WrappedKey | None: ...

    def set_wrapped(self, user_id: UUID, key: WrappedKey) -> None: ...

    def users_with_keys(self) -> Iterable[UUID]: ...


class KeyManager:
    def __init__(self, kek_ring: dict[int, bytes], store: WrappedKeyStore) -> None:
        if not kek_ring:
            raise ValueError("the KEK ring is empty")
        self._ring = dict(kek_ring)
        self._store = store
        self._cache: dict[UUID, DataKey] = {}

    @property
    def current_version(self) -> int:
        return max(self._ring)

    @staticmethod
    def _wrap_ad(user_id: UUID, version: int) -> bytes:
        return f"dek|{user_id}|kek-v{version}".encode()

    def _wrap(self, user_id: UUID, material: bytes) -> WrappedKey:
        version = self.current_version
        sealed = seal(self._ring[version], material, self._wrap_ad(user_id, version))
        return WrappedKey(version, sealed)

    def _unwrap(self, user_id: UUID, key: WrappedKey) -> bytes:
        kek = self._ring.get(key.kek_version)
        if kek is None:
            raise DecryptionError(f"KEK version {key.kek_version} is not in the key ring")
        return open_sealed(kek, key.wrapped, self._wrap_ad(user_id, key.kek_version))

    def dek_for(self, user_id: UUID) -> DataKey:
        """The user's data key, created (and stored wrapped) on first use."""
        if user_id in self._cache:
            return self._cache[user_id]
        stored = self._store.get_wrapped(user_id)
        if stored is None:
            material = secrets.token_bytes(32)
            self._store.set_wrapped(user_id, self._wrap(user_id, material))
        else:
            material = self._unwrap(user_id, stored)
        key = DataKey(user_id, material)
        self._cache[user_id] = key
        return key

    def rotate_kek(self, users: Sequence[UUID] | None = None) -> int:
        """Re-wrap every DEK under the current KEK; returns how many were re-wrapped."""
        count = 0
        for user_id in list(users if users is not None else self._store.users_with_keys()):
            stored = self._store.get_wrapped(user_id)
            if stored is None or stored.kek_version == self.current_version:
                continue
            self._store.set_wrapped(user_id, self._wrap(user_id, self._unwrap(user_id, stored)))
            count += 1
        return count
