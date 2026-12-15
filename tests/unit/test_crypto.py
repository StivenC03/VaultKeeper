"""Unit tests of hashing (Strategy/Adapter), TOTP (Adapter) and envelope encryption."""

from __future__ import annotations

import os
from uuid import UUID, uuid4

import pyotp
import pytest

from vaultkeeper.core.crypto.envelope import (
    DataKey,
    DecryptionError,
    KeyManager,
    WrappedKey,
    open_sealed,
    seal,
)
from vaultkeeper.core.crypto.hashing import Argon2idHasher, FastTestHasher
from vaultkeeper.core.crypto.totp import PyOtpVerifier


# ------------------------------------------------------------------ hashing
@pytest.fixture(scope="module")
def argon() -> Argon2idHasher:
    # Small parameters to keep the test fast; production uses m = 64 MiB.
    return Argon2idHasher(b"p" * 32, memory_cost_kib=1024, time_cost=1, parallelism=1)


def test_argon2id_verifies_and_returns_false_on_mismatch(argon: Argon2idHasher):
    stored = argon.hash("master password")
    assert stored.startswith("$argon2id$")
    assert argon.verify("master password", stored)
    assert not argon.verify("Master password", stored)
    assert not argon.verify("master password", "not a hash")  # library errors -> False


def test_the_pepper_is_required_to_verify(argon: Argon2idHasher):
    stored = argon.hash("master password")
    other = Argon2idHasher(b"q" * 32, memory_cost_kib=1024, time_cost=1, parallelism=1)
    assert not other.verify("master password", stored)


def test_needs_rehash_when_parameters_change(argon: Argon2idHasher):
    stored = argon.hash("pw")
    stronger = Argon2idHasher(b"p" * 32, memory_cost_kib=2048, time_cost=1, parallelism=1)
    assert not argon.needs_rehash(stored)
    assert stronger.needs_rehash(stored) and stronger.verify("pw", stored)


def test_production_parameters_match_the_architecture():
    params = Argon2idHasher(b"p" * 32)._ph
    assert (params.memory_cost, params.time_cost, params.parallelism) == (65536, 3, 4)


def test_fast_test_hasher_behaves_like_a_hasher():
    hasher = FastTestHasher()
    stored = hasher.hash("pw")
    assert hasher.verify("pw", stored) and not hasher.verify("px", stored)


# ------------------------------------------------------------------ TOTP
def test_totp_accepts_adjacent_windows_and_cleans_input():
    now = 1_800_000_015.0
    verifier = PyOtpVerifier(clock=lambda: now)
    seed = verifier.new_seed()
    totp = pyotp.TOTP(seed)
    current = int(now) // 30
    assert verifier.matched_step(seed, totp.at(now)) == current
    assert verifier.matched_step(seed, totp.at(now - 30)) == current - 1
    assert verifier.matched_step(seed, totp.at(now + 30)) == current + 1
    assert verifier.matched_step(seed, totp.at(now - 90)) is None
    spaced = totp.at(now)[:3] + " " + totp.at(now)[3:]
    assert verifier.verify(seed, spaced)
    assert not verifier.verify(seed, "abcdef") and not verifier.verify(seed, "12345")


def test_provisioning_uri_names_the_issuer():
    verifier = PyOtpVerifier()
    uri = verifier.provisioning_uri(verifier.new_seed(), "alice")
    assert uri.startswith("otpauth://totp/VaultKeeper:alice") and "issuer=VaultKeeper" in uri


# ------------------------------------------------------------------ envelope encryption
class MemoryKeyStore:
    def __init__(self) -> None:
        self.keys: dict[UUID, WrappedKey] = {}

    def get_wrapped(self, user_id: UUID) -> WrappedKey | None:
        return self.keys.get(user_id)

    def set_wrapped(self, user_id: UUID, key: WrappedKey) -> None:
        self.keys[user_id] = key

    def users_with_keys(self):
        return list(self.keys)


def test_seal_uses_a_fresh_nonce_and_detects_tampering():
    key = os.urandom(32)
    a, b = seal(key, b"secret", b"ad"), seal(key, b"secret", b"ad")
    assert a != b and a[:12] != b[:12]
    assert open_sealed(key, a, b"ad") == b"secret"
    tampered = a[:-1] + bytes([a[-1] ^ 1])
    with pytest.raises(DecryptionError):
        open_sealed(key, tampered, b"ad")
    with pytest.raises(DecryptionError):
        open_sealed(key, a, b"other context")


def test_field_ciphertext_is_bound_to_its_user_and_field():
    material = os.urandom(32)
    alice, bob = DataKey(uuid4(), material), DataKey(uuid4(), material)
    sealed = alice.encrypt("hunter2", "entry-1", "password")
    assert alice.decrypt(sealed, "entry-1", "password") == "hunter2"
    with pytest.raises(DecryptionError):
        bob.decrypt(sealed, "entry-1", "password")  # same key material, other owner
    with pytest.raises(DecryptionError):
        alice.decrypt(sealed, "entry-1", "username")


def test_key_manager_creates_a_dek_once_and_stores_it_wrapped():
    store, user = MemoryKeyStore(), uuid4()
    first = KeyManager({1: os.urandom(32)}, store)
    dek = first.dek_for(user)
    assert store.keys[user].kek_version == 1
    assert dek.material not in store.keys[user].wrapped
    ring = first._ring
    assert KeyManager(ring, store).dek_for(user).material == dek.material


def test_kek_rotation_rewraps_without_changing_the_dek():
    store, users = MemoryKeyStore(), [uuid4() for _ in range(3)]
    old = {1: os.urandom(32)}
    deks = {u: KeyManager(old, store).dek_for(u).material for u in users}
    ring = {**old, 2: os.urandom(32)}
    rotated = KeyManager(ring, store).rotate_kek()
    assert rotated == 3 and all(store.keys[u].kek_version == 2 for u in users)
    # Data encrypted before the rotation is still readable with the new ring only...
    assert all(KeyManager(ring, store).dek_for(u).material == deks[u] for u in users)
    # ...and the old KEK can be retired once everything is re-wrapped.
    assert all(KeyManager({2: ring[2]}, store).dek_for(u).material == deks[u] for u in users)
    assert KeyManager(ring, store).rotate_kek() == 0


def test_unknown_kek_version_is_an_error():
    store, user = MemoryKeyStore(), uuid4()
    KeyManager({1: os.urandom(32)}, store).dek_for(user)
    with pytest.raises(DecryptionError):
        KeyManager({2: os.urandom(32)}, store).dek_for(user)
