"""Vault entries: the table and the record exchanged by the repository stack."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, LargeBinary, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from vaultkeeper.core.db import Base

#: User-provided fields: all of them are encrypted (AD, Section 8.6).
FIELDS = ("title", "url", "username", "password", "notes", "tags")


def utcnow() -> datetime:
    return datetime.now(UTC)


class VaultEntryRow(Base):
    """Only identifiers, owner and timestamps are stored in clear."""

    __tablename__ = "vault_entries"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    title_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    url_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    username_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    password_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    notes_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    tags_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)


@dataclass(frozen=True)
class VaultEntry:
    """A vault entry as it travels through the repository stack.

    Above the EncryptingRepository the six fields are plain ``str``; below it
    they are ``bytes`` (nonce || ciphertext || tag): the SQL repository and
    the database only ever see ciphertext.
    """

    owner: uuid.UUID
    title: str | bytes = ""
    url: str | bytes = ""
    username: str | bytes = ""
    password: str | bytes = ""
    notes: str | bytes = ""
    tags: str | bytes = ""
    id: uuid.UUID = field(default_factory=uuid.uuid4)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)

    def with_fields(self, **values: str | bytes) -> VaultEntry:
        return replace(self, **values)

    def text(self, name: str) -> str:
        value = getattr(self, name)
        if not isinstance(value, str):  # pragma: no cover - programming error
            raise TypeError(f"field {name!r} is still encrypted")
        return value

    @property
    def tag_list(self) -> list[str]:
        return [t.strip() for t in self.text("tags").split(",") if t.strip()]


class EntryNotFound(Exception):
    """The entry does not exist *or* belongs to another user: never tell which (QAS-3)."""
