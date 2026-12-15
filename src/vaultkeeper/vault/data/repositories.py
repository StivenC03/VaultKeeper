"""VaultRepository interface and its real subjects (SQL and in-memory)."""

from __future__ import annotations

from typing import Protocol
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from vaultkeeper.core.db import as_utc
from vaultkeeper.vault.data.models import FIELDS, EntryNotFound, VaultEntry, VaultEntryRow


class VaultRepository(Protocol):
    """Common interface of every object of the stack (Proxy and Decorator)."""

    def get(self, entry_id: UUID) -> VaultEntry: ...

    def owner_of(self, entry_id: UUID) -> UUID | None: ...

    def list(self, owner: UUID) -> list[VaultEntry]: ...

    def add(self, entry: VaultEntry) -> VaultEntry: ...

    def update(self, entry: VaultEntry) -> VaultEntry: ...

    def delete(self, entry_id: UUID) -> None: ...


def _to_entry(row: VaultEntryRow) -> VaultEntry:
    return VaultEntry(
        id=row.id,
        owner=row.owner_id,
        created_at=as_utc(row.created_at) or row.created_at,
        updated_at=as_utc(row.updated_at) or row.updated_at,
        **{name: getattr(row, f"{name}_enc") for name in FIELDS},
    )


def _sealed(entry: VaultEntry) -> dict[str, bytes]:
    values = {}
    for name in FIELDS:
        value = getattr(entry, name)
        if not isinstance(value, bytes):
            # Defence in depth: refuse to store plaintext if a decorator is missing.
            raise TypeError(f"refusing to store unencrypted field {name!r}")
        values[f"{name}_enc"] = value
    return values


class SqlVaultRepository:
    """Real subject: stores ciphertext rows with SQLAlchemy."""

    def __init__(self, db: Session) -> None:
        self._db = db

    def get(self, entry_id: UUID) -> VaultEntry:
        row = self._db.get(VaultEntryRow, entry_id)
        if row is None:
            raise EntryNotFound(entry_id)
        return _to_entry(row)

    def owner_of(self, entry_id: UUID) -> UUID | None:
        """Metadata only: nothing is decrypted to answer."""
        return self._db.scalar(select(VaultEntryRow.owner_id).where(VaultEntryRow.id == entry_id))

    def list(self, owner: UUID) -> list[VaultEntry]:
        rows = self._db.scalars(select(VaultEntryRow).where(VaultEntryRow.owner_id == owner))
        return [_to_entry(r) for r in rows]

    def add(self, entry: VaultEntry) -> VaultEntry:
        self._db.add(
            VaultEntryRow(
                id=entry.id,
                owner_id=entry.owner,
                created_at=entry.created_at,
                updated_at=entry.updated_at,
                **_sealed(entry),
            )
        )
        self._db.flush()
        return entry

    def update(self, entry: VaultEntry) -> VaultEntry:
        row = self._db.get(VaultEntryRow, entry.id)
        if row is None:
            raise EntryNotFound(entry.id)
        for column, value in _sealed(entry).items():
            setattr(row, column, value)
        row.updated_at = entry.updated_at
        self._db.flush()
        return entry

    def delete(self, entry_id: UUID) -> None:
        self._db.execute(delete(VaultEntryRow).where(VaultEntryRow.id == entry_id))


class InMemoryVaultRepository:
    """Real subject for the tests: same behaviour, no database (QAS-11)."""

    def __init__(self) -> None:
        self.rows: dict[UUID, VaultEntry] = {}

    def get(self, entry_id: UUID) -> VaultEntry:
        if entry_id not in self.rows:
            raise EntryNotFound(entry_id)
        return self.rows[entry_id]

    def owner_of(self, entry_id: UUID) -> UUID | None:
        entry = self.rows.get(entry_id)
        return entry.owner if entry else None

    def list(self, owner: UUID) -> list[VaultEntry]:
        return [e for e in self.rows.values() if e.owner == owner]

    def add(self, entry: VaultEntry) -> VaultEntry:
        _sealed(entry)
        self.rows[entry.id] = entry
        return entry

    def update(self, entry: VaultEntry) -> VaultEntry:
        if entry.id not in self.rows:
            raise EntryNotFound(entry.id)
        _sealed(entry)
        self.rows[entry.id] = entry.with_fields(created_at=self.rows[entry.id].created_at)
        return entry

    def delete(self, entry_id: UUID) -> None:
        self.rows.pop(entry_id, None)
