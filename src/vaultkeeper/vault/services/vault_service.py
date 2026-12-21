"""Vault use cases (FR-04): create, view, edit, delete and search entries."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session

from vaultkeeper.vault.data.models import EntryNotFound, VaultEntry
from vaultkeeper.vault.data.repositories import VaultRepository
from vaultkeeper.vault.domain.entries import EntryDraft, InvalidEntry, matches
from vaultkeeper.vault.domain.health import HealthReport, build_report

__all__ = ["EntryNotFound", "InvalidEntry", "VaultService"]


class VaultService:
    """Works only on the protected repository stack it receives (never on SQL)."""

    def __init__(
        self,
        db: Session,
        repository: VaultRepository,
        principal: UUID,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._db = db
        self._repo = repository
        self._principal = principal
        self._clock = clock

    def list_entries(self, query: str = "") -> list[VaultEntry]:
        entries = self._repo.list(self._principal)
        if query.strip():
            entries = [e for e in entries if matches(e, query)]
        return sorted(entries, key=lambda e: e.text("title").lower())

    def health_report(self) -> HealthReport:
        """FR-09: another access path to the vault, protected by the same stack."""
        return build_report(self._repo.list(self._principal))

    def all_tags(self) -> list[str]:
        tags = {t for e in self._repo.list(self._principal) for t in e.tag_list}
        return sorted(tags)

    def get(self, entry_id: UUID) -> VaultEntry:
        try:
            return self._repo.get(entry_id)
        finally:
            self._db.commit()  # the EntryViewed / AccessDenied record is kept either way

    def create(self, draft: EntryDraft) -> VaultEntry:
        now = self._clock()
        entry = VaultEntry(
            owner=self._principal,
            title=draft.title,
            url=draft.url,
            username=draft.username,
            password=draft.password,
            notes=draft.notes,
            tags=draft.tags,
            created_at=now,
            updated_at=now,
        )
        saved = self._repo.add(entry)
        self._db.commit()
        return saved

    def update(self, entry_id: UUID, draft: EntryDraft) -> VaultEntry:
        """Replace the fields of an entry (the proxy checks the owner first)."""
        entry = VaultEntry(
            id=entry_id,
            owner=self._principal,
            title=draft.title,
            url=draft.url,
            username=draft.username,
            password=draft.password,
            notes=draft.notes,
            tags=draft.tags,
            updated_at=self._clock(),
        )
        try:
            saved = self._repo.update(entry)
        finally:
            self._db.commit()
        return saved

    def delete(self, entry_id: UUID) -> None:
        try:
            self._repo.delete(entry_id)
        finally:
            self._db.commit()
