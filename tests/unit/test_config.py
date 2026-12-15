"""Unit tests of settings and secrets loading."""

from __future__ import annotations

import base64
import os

import pytest

from vaultkeeper.core.config import ConfigurationError, Secrets, parse_kek_ring
from vaultkeeper.core.crypto.keys import derive_key


def b64(n: int = 32) -> str:
    return base64.b64encode(os.urandom(n)).decode()


def test_kek_ring_supports_several_versions():
    ring = parse_kek_ring(f"# comment\n1:{b64()}\n2:{b64()}\n")
    assert sorted(ring) == [1, 2] and all(len(k) == 32 for k in ring.values())


@pytest.mark.parametrize("text", ["", "abc", f"x:{b64()}", f"1:{b64(16)}", "1:not base64!"])
def test_malformed_kek_ring_is_rejected(text):
    with pytest.raises(ConfigurationError):
        parse_kek_ring(text)


def test_secrets_are_read_from_files(tmp_path):
    (tmp_path / "kek_ring").write_text(f"1:{b64()}\n")
    (tmp_path / "audit_mac_key").write_text(b64() + "\n")
    (tmp_path / "pepper").write_text(b64())
    secrets = Secrets.from_directory(tmp_path)
    assert len(secrets.pepper) == 32 and 1 in secrets.kek_ring


def test_missing_secret_is_a_configuration_error(tmp_path):
    with pytest.raises(ConfigurationError):
        Secrets.from_directory(tmp_path)


def test_secrets_never_appear_in_repr():
    secrets = Secrets.generate()
    assert secrets.pepper.hex() not in repr(secrets)
    assert "kek_versions=[1]" in repr(secrets)


def test_derived_keys_are_independent_per_purpose():
    master = os.urandom(32)
    assert derive_key(master, "a") != derive_key(master, "b")
    assert derive_key(master, "a") == derive_key(master, "a")
