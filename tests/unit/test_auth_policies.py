"""Unit tests of the domain rules of authentication."""

from __future__ import annotations

import pytest

from vaultkeeper.auth.domain.policies import (
    PolicyViolation,
    RecoveryCodes,
    check_master_password,
    check_username,
    normalise_recovery_code,
)


@pytest.mark.parametrize("name", ["alice", "Bob_99", "a.b-c", "x" * 32])
def test_valid_usernames_are_normalised(name):
    assert check_username(f"  {name} ") == name.lower()


@pytest.mark.parametrize("name", ["ab", "x" * 33, "-alice", "al ice", "alice!", "<script>"])
def test_invalid_usernames_are_refused(name):
    with pytest.raises(PolicyViolation):
        check_username(name)


def test_master_password_rules():
    check_master_password("a long and unusual sentence", "alice")
    for bad in ["short", "qwertyuiop123", "aaaaaaaaaaaaaaaa", "x" * 129]:
        with pytest.raises(PolicyViolation):
            check_master_password(bad)


def test_recovery_codes_are_unique_and_normalised():
    codes = RecoveryCodes.generate().codes
    assert len(set(codes)) == 10 and all(len(c) == 11 and c[5] == "-" for c in codes)
    assert normalise_recovery_code(codes[0].upper().replace("-", " ")) == codes[0]
