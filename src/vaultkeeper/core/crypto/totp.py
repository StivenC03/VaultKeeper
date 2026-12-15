"""TOTP second factor (RFC 6238): Adapter around pyotp.

``PyOtpVerifier`` adapts pyotp to our ``TotpVerifier`` interface: it cleans the
code typed by the user, accepts the previous and next 30-second window (phones
whose clock is a few seconds off) and returns the matched time step, so that the
service can refuse a code that was already used (replay protection).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

import pyotp

ISSUER = "VaultKeeper"
STEP_SECONDS = 30


class TotpVerifier(Protocol):
    """Target interface used by the two-factor service."""

    def new_seed(self) -> str: ...

    def provisioning_uri(self, seed: str, username: str) -> str: ...

    def verify(self, seed: str, code: str) -> bool: ...

    def matched_step(self, seed: str, code: str) -> int | None: ...


class PyOtpVerifier:
    def __init__(self, valid_window: int = 1, clock: Callable[[], float] = time.time) -> None:
        self._valid_window = valid_window
        self._clock = clock

    def new_seed(self) -> str:
        return pyotp.random_base32(length=32)  # 160 bits

    def provisioning_uri(self, seed: str, username: str) -> str:
        return pyotp.TOTP(seed).provisioning_uri(name=username, issuer_name=ISSUER)

    @staticmethod
    def _clean(code: str) -> str:
        return "".join(code.split()).replace("-", "")

    def matched_step(self, seed: str, code: str) -> int | None:
        code = self._clean(code)
        if len(code) != 6 or not code.isdigit():
            return None
        totp = pyotp.TOTP(seed)  # adaptee
        now = self._clock()
        current = int(now) // STEP_SECONDS
        for offset in range(-self._valid_window, self._valid_window + 1):
            step = current + offset
            if totp.verify(code, for_time=step * STEP_SECONDS, valid_window=0):
                return step
        return None

    def verify(self, seed: str, code: str) -> bool:
        return self.matched_step(seed, code) is not None
