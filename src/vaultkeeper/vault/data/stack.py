"""The vault repository stack: Proxy, Decorators and the Factory Method that builds it.

From the outside in (ADR-0005, Design Patterns document Section 4):

    AuditingRepository(OwnershipProxy(EncryptingRepository(<storage>), principal))

* The auditing decorator is outermost, so it also sees the accesses denied by
  the proxy and publishes AccessDenied for them.
* The proxy comes before the encrypting decorator, so an entry of another user
  is refused before any key is loaded or any byte is decrypted.
* Everything below the encrypting decorator handles only ciphertext.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy.orm import Session

from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import (
    AccessDenied,
    EntryCreated,
    EntryDeleted,
    EntryUpdated,
    EntryViewed,
)
from vaultkeeper.vault.data.models import FIELDS, EntryNotFound, VaultEntry
from vaultkeeper.vault.data.repositories import (
    InMemoryVaultRepository,
    SqlVaultRepository,
    VaultRepository,
)


# ============================================================== Proxy
class OwnershipProxy:
    """Protection proxy: users see and change only their own entries (QAS-3)."""

    def __init__(self, inner: VaultRepository, principal: UUID) -> None:
        self._inner = inner
        self._principal = principal

    def _ensure_owner(self, entry_id: UUID) -> None:
        # Cheap metadata query; a foreign entry and a missing one look the same.
        if self._inner.owner_of(entry_id) != self._principal:
            raise EntryNotFound(entry_id)

    def get(self, entry_id: UUID) -> VaultEntry:
        self._ensure_owner(entry_id)
        return self._inner.get(entry_id)

    def owner_of(self, entry_id: UUID) -> UUID | None:
        return self._inner.owner_of(entry_id)

    def list(self, owner: UUID) -> list[VaultEntry]:
        # Whatever the caller asks, only the principal's entries are listed.
        return self._inner.list(self._principal)

    def add(self, entry: VaultEntry) -> VaultEntry:
        # The owner is always the principal, never a value sent by the browser.
        return self._inner.add(entry.with_fields(owner=self._principal))

    def update(self, entry: VaultEntry) -> VaultEntry:
        self._ensure_owner(entry.id)
        return self._inner.update(entry.with_fields(owner=self._principal))

    def delete(self, entry_id: UUID) -> None:
        self._ensure_owner(entry_id)
        self._inner.delete(entry_id)


# ============================================================== Decorators
class RepositoryDecorator(ABC):  # noqa: B024 - abstract role, every method has a default
    """Base decorator: forwards every call to the wrapped repository."""

    def __init__(self, inner: VaultRepository) -> None:
        self._inner = inner

    def get(self, entry_id: UUID) -> VaultEntry:
        return self._inner.get(entry_id)

    def owner_of(self, entry_id: UUID) -> UUID | None:
        return self._inner.owner_of(entry_id)

    def list(self, owner: UUID) -> list[VaultEntry]:
        return self._inner.list(owner)

    def add(self, entry: VaultEntry) -> VaultEntry:
        return self._inner.add(entry)

    def update(self, entry: VaultEntry) -> VaultEntry:
        return self._inner.update(entry)

    def delete(self, entry_id: UUID) -> None:
        self._inner.delete(entry_id)


class EncryptingRepository(RepositoryDecorator):
    """Encrypts every field on write and decrypts it on read (QAS-1).

    AES-256-GCM under the owner's data key; the associated data binds each
    ciphertext to its owner, entry and field, so a ciphertext copied into
    another entry or another account cannot be decrypted.
    """

    def __init__(self, inner: VaultRepository, keys: KeyManager) -> None:
        super().__init__(inner)
        self._keys = keys

    @staticmethod
    def _context(entry: VaultEntry) -> str:
        return f"entry:{entry.id}"

    def _seal(self, entry: VaultEntry) -> VaultEntry:
        key = self._keys.dek_for(entry.owner)
        context = self._context(entry)
        return entry.with_fields(
            **{name: key.encrypt(entry.text(name), context, name) for name in FIELDS}
        )

    def _open(self, entry: VaultEntry) -> VaultEntry:
        key = self._keys.dek_for(entry.owner)
        context = self._context(entry)
        values = {}
        for name in FIELDS:
            sealed = getattr(entry, name)
            values[name] = key.decrypt(sealed, context, name)
        return entry.with_fields(**values)

    def get(self, entry_id: UUID) -> VaultEntry:
        return self._open(self._inner.get(entry_id))

    def list(self, owner: UUID) -> list[VaultEntry]:
        return [self._open(e) for e in self._inner.list(owner)]

    def add(self, entry: VaultEntry) -> VaultEntry:
        self._inner.add(self._seal(entry))
        return entry

    def update(self, entry: VaultEntry) -> VaultEntry:
        self._inner.update(self._seal(entry))
        return entry


@dataclass(frozen=True)
class Origin:
    """Who is acting, for the audit events."""

    principal: UUID
    ip: str = ""
    user_agent: str = ""


class AuditingRepository(RepositoryDecorator):
    """Publishes a security event for every access, allowed or denied (QAS-5)."""

    def __init__(self, inner: VaultRepository, bus: SecurityEventBus, origin: Origin) -> None:
        super().__init__(inner)
        self._bus = bus
        self._origin = origin

    def _common(self) -> dict[str, object]:
        o = self._origin
        return {"user_id": o.principal, "ip": o.ip, "user_agent": o.user_agent}

    def _denied(self, entry_id: UUID) -> None:
        self._bus.publish(AccessDenied(resource=f"vault entry {entry_id}", **self._common()))

    def get(self, entry_id: UUID) -> VaultEntry:
        try:
            entry = self._inner.get(entry_id)
        except EntryNotFound:
            self._denied(entry_id)
            raise
        self._bus.publish(EntryViewed(entry_id=entry_id, **self._common()))
        return entry

    def add(self, entry: VaultEntry) -> VaultEntry:
        saved = self._inner.add(entry)
        self._bus.publish(EntryCreated(entry_id=saved.id, **self._common()))
        return saved

    def update(self, entry: VaultEntry) -> VaultEntry:
        try:
            saved = self._inner.update(entry)
        except EntryNotFound:
            self._denied(entry.id)
            raise
        self._bus.publish(EntryUpdated(entry_id=saved.id, **self._common()))
        return saved

    def delete(self, entry_id: UUID) -> None:
        try:
            self._inner.delete(entry_id)
        except EntryNotFound:
            self._denied(entry_id)
            raise
        self._bus.publish(EntryDeleted(entry_id=entry_id, **self._common()))


# ============================================================== Factory Method
class VaultRepositoryFactory(ABC):
    """Creator: always builds the stack in the same order (no stack without the proxy).

    Only the innermost repository varies, and it is chosen by the factory method
    ``_storage``. Services receive the protected stack and can never obtain the
    storage repository directly.
    """

    def __init__(self, keys: KeyManager, bus: SecurityEventBus) -> None:
        self._keys = keys
        self._bus = bus

    @abstractmethod
    def _storage(self) -> VaultRepository:  # factory method
        ...

    def create(self, origin: Origin) -> VaultRepository:
        encrypted = EncryptingRepository(self._storage(), self._keys)
        protected = OwnershipProxy(encrypted, origin.principal)
        return AuditingRepository(protected, self._bus, origin)


class SqlRepositoryFactory(VaultRepositoryFactory):
    def __init__(self, db: Session, keys: KeyManager, bus: SecurityEventBus) -> None:
        super().__init__(keys, bus)
        self._db = db

    def _storage(self) -> VaultRepository:
        return SqlVaultRepository(self._db)


class InMemoryRepositoryFactory(VaultRepositoryFactory):
    """Used by the tests: the real proxy and decorators, without a database."""

    def __init__(
        self, keys: KeyManager, bus: SecurityEventBus, storage: InMemoryVaultRepository
    ) -> None:
        super().__init__(keys, bus)
        self.storage = storage

    def _storage(self) -> VaultRepository:
        return self.storage
