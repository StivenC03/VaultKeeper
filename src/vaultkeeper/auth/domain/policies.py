"""Domain rules of authentication: usernames, master passwords, recovery codes."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from functools import lru_cache

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")

MIN_PASSWORD_LENGTH = 12  # FR-01
MAX_PASSWORD_LENGTH = 128  # bounds the cost of hashing

RECOVERY_CODE_COUNT = 10  # FR-03
_RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o, 1/l/i


class PolicyViolation(ValueError):
    """A user input does not respect a domain rule; the message is shown to the user."""


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    """Passwords from breach corpora, bundled with zxcvbn (NIST SP 800-63B blocklist)."""
    from zxcvbn.frequency_lists import FREQUENCY_LISTS

    return frozenset(FREQUENCY_LISTS["passwords"])


def normalise_username(username: str) -> str:
    return username.strip().lower()


def check_username(username: str) -> str:
    name = normalise_username(username)
    if not USERNAME_RE.fullmatch(name):
        raise PolicyViolation(
            "The username must be 3-32 characters: letters, digits, dot, dash or underscore, "
            "starting with a letter or digit."
        )
    return name


def check_master_password(password: str, username: str = "") -> None:
    """NIST SP 800-63B: length and a blocklist, no composition rules."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PolicyViolation(
            f"The master password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PolicyViolation(
            f"The master password must be at most {MAX_PASSWORD_LENGTH} characters long."
        )
    lowered = password.lower()
    if lowered in _common_passwords() or len(set(lowered)) <= 2:
        raise PolicyViolation("This password is too common. Choose a less predictable one.")
    if username and normalise_username(username) in lowered:
        raise PolicyViolation("The master password must not contain the username.")


@dataclass(frozen=True)
class RecoveryCodes:
    """Plain codes, shown to the user exactly once after enrolment."""

    codes: tuple[str, ...]

    @classmethod
    def generate(cls, count: int = RECOVERY_CODE_COUNT) -> RecoveryCodes:
        def one() -> str:
            raw = "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(10))  # ~49 bits
            return f"{raw[:5]}-{raw[5:]}"

        return cls(tuple(one() for _ in range(count)))


def normalise_recovery_code(code: str) -> str:
    cleaned = "".join(ch for ch in code.lower() if ch.isalnum())
    return f"{cleaned[:5]}-{cleaned[5:]}" if len(cleaned) == 10 else cleaned
