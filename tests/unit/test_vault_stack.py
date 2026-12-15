"""Unit tests of the vault repository stack: Proxy, Decorators and Factory Method.

They use the InMemoryRepositoryFactory: the real proxy and decorators, no database.
"""

from __future__ import annotations

import os
from uuid import UUID, uuid4

import pytest

from tests.unit.test_crypto import MemoryKeyStore
from vaultkeeper.core.crypto.envelope import DecryptionError, KeyManager
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import SecurityEvent
from vaultkeeper.vault.data.models import FIELDS, EntryNotFound, VaultEntry
from vaultkeeper.vault.data.repositories import InMemoryVaultRepository
from vaultkeeper.vault.data.stack import (
    AuditingRepository,
    EncryptingRepository,
    InMemoryRepositoryFactory,
    Origin,
    OwnershipProxy,
)
from vaultkeeper.vault.domain.entries import EntryDraft, InvalidEntry, matches

ALICE, BOB = uuid4(), uuid4()


class Recorder:
    def __init__(self) -> None:
        self.events: list[SecurityEvent] = []

    def on_event(self, event: SecurityEvent) -> None:
        self.events.append(event)

    @property
    def names(self) -> list[str]:
        return [e.name for e in self.events]


@pytest.fixture
def world():
    storage = InMemoryVaultRepository()
    keys = KeyManager({1: os.urandom(32)}, MemoryKeyStore())
    bus, recorder = SecurityEventBus(), Recorder()
    bus.subscribe(SecurityEvent, recorder)
    factory = InMemoryRepositoryFactory(keys, bus, storage)
    return factory, storage, recorder


def entry(owner: UUID, title: str = "Mail", password: str = "hunter2") -> VaultEntry:
    return VaultEntry(owner=owner, title=title, username="alice@example.com", password=password)


# ------------------------------------------------------------------ Factory Method
def test_factory_always_builds_the_stack_in_the_documented_order(world):
    factory, storage, _ = world
    stack = factory.create(Origin(ALICE))
    assert isinstance(stack, AuditingRepository)
    proxy = stack._inner
    assert isinstance(proxy, OwnershipProxy)
    encrypting = proxy._inner
    assert isinstance(encrypting, EncryptingRepository)
    assert encrypting._inner is storage


# ------------------------------------------------------------------ Decorator: encryption
def test_storage_below_the_encrypting_decorator_holds_only_ciphertext(world):
    factory, storage, _ = world
    saved = factory.create(Origin(ALICE)).add(entry(ALICE))
    raw = storage.rows[saved.id]
    for name in FIELDS:
        assert isinstance(getattr(raw, name), bytes)
    assert b"hunter2" not in raw.password and b"Mail" not in raw.title


def test_reading_decrypts_the_entry(world):
    factory, _, _ = world
    alice = factory.create(Origin(ALICE))
    saved = alice.add(entry(ALICE))
    assert alice.get(saved.id).password == "hunter2"
    assert [e.title for e in alice.list(ALICE)] == ["Mail"]


def test_ciphertext_copied_into_another_entry_cannot_be_decrypted(world):
    factory, storage, _ = world
    alice = factory.create(Origin(ALICE))
    a, b = alice.add(entry(ALICE, "A", "pw-a")), alice.add(entry(ALICE, "B", "pw-b"))
    storage.rows[b.id] = storage.rows[b.id].with_fields(password=storage.rows[a.id].password)
    with pytest.raises(DecryptionError):
        alice.get(b.id)


def test_storage_refuses_plaintext_if_the_encrypting_decorator_is_missing():
    with pytest.raises(TypeError, match="unencrypted"):
        InMemoryVaultRepository().add(entry(ALICE))


# ------------------------------------------------------------------ Proxy: ownership
def test_proxy_hides_other_users_entries_like_missing_ones(world):
    factory, _, _ = world
    saved = factory.create(Origin(ALICE)).add(entry(ALICE))
    bob = factory.create(Origin(BOB))
    for action in (
        lambda: bob.get(saved.id),
        lambda: bob.get(uuid4()),
        lambda: bob.update(entry(BOB).with_fields(id=saved.id)),
        lambda: bob.delete(saved.id),
    ):
        with pytest.raises(EntryNotFound):
            action()
    assert bob.list(ALICE) == []  # the owner argument is ignored: only the principal's


def test_proxy_sets_the_owner_whatever_the_caller_sends(world):
    factory, storage, _ = world
    saved = factory.create(Origin(BOB)).add(entry(ALICE))  # Bob tries to write into Alice's vault
    assert storage.rows[saved.id].owner == BOB


def test_foreign_entries_are_refused_before_any_key_is_loaded(world):
    factory, storage, _ = world
    saved = factory.create(Origin(ALICE)).add(entry(ALICE))

    class ExplodingKeys:
        def dek_for(self, user_id):  # pragma: no cover - must not be called
            raise AssertionError("key loaded for a foreign entry")

    proxy = OwnershipProxy(EncryptingRepository(storage, ExplodingKeys()), BOB)
    with pytest.raises(EntryNotFound):
        proxy.get(saved.id)


# ------------------------------------------------------------------ Decorator: auditing
def test_every_access_allowed_or_denied_is_published(world):
    factory, _, recorder = world
    alice = factory.create(Origin(ALICE, "198.51.100.1"))
    saved = alice.add(entry(ALICE))
    alice.get(saved.id)
    alice.update(saved.with_fields(title="Mail 2"))
    with pytest.raises(EntryNotFound):
        factory.create(Origin(BOB)).get(saved.id)
    alice.delete(saved.id)
    assert recorder.names == [
        "EntryCreated",
        "EntryViewed",
        "EntryUpdated",
        "AccessDenied",
        "EntryDeleted",
    ]
    assert recorder.events[0].ip == "198.51.100.1"
    denied = recorder.events[3]
    assert denied.user_id == BOB and str(saved.id) in denied.details()["resource"]


# ------------------------------------------------------------------ domain rules
def test_drafts_are_validated_and_normalised():
    draft = EntryDraft.parse(title=" Bank ", url="bank.example.com", tags="Money, money, work")
    assert draft.title == "Bank" and draft.url == "https://bank.example.com"
    assert draft.tags == "money, work"
    assert EntryDraft.parse(title="x", url="localhost:8080").url == "https://localhost:8080"
    for bad in (
        {"title": ""},
        {"title": "x", "url": "javascript:alert(1)"},
        {"title": "x", "url": "JavaScript:alert(1)"},
        {"title": "x", "url": "data:text/html,x"},
        {"title": "x" * 101},
        {"title": "x", "notes": "n" * 5001},
    ):
        with pytest.raises(InvalidEntry):
            EntryDraft.parse(**bad)


def test_search_matches_all_terms_case_insensitively():
    e = VaultEntry(
        owner=ALICE,
        title="University mail",
        url="https://mail.poliba.it",
        username="s.cfarku",
        tags="study",
    )
    assert matches(e, "POLIBA mail") and matches(e, "study")
    assert not matches(e, "bank")
