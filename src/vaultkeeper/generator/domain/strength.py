"""Strength explanation (FR-08): entropy turned into guessing times users understand."""

from __future__ import annotations

from dataclasses import dataclass

#: Attack scenarios, in guesses per second.
SCENARIOS = (
    ("Online attack on a website with rate limiting", 10 / 3600),
    ("Offline attack on a slow hash (e.g. Argon2id)", 1e4),
    ("Offline attack on a fast hash with a GPU cluster", 1e12),
)

SECONDS_PER_YEAR = 365.25 * 24 * 3600


@dataclass(frozen=True)
class Estimate:
    scenario: str
    time: str


@dataclass(frozen=True)
class Strength:
    bits: float
    label: str
    level: str  # weak | fair | strong | very-strong (CSS class)
    estimates: tuple[Estimate, ...]
    explanation: str


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "less than a second"
    units = (("year", SECONDS_PER_YEAR), ("day", 86400), ("hour", 3600), ("minute", 60))
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            if name == "year" and value >= 1e6:
                return (
                    "more than a million years"
                    if value < 1e9
                    else "longer than the age of the universe"
                )
            amount = round(value)
            return f"about {amount} {name}{'s' if amount != 1 else ''}"
    amount = round(seconds)
    return f"about {amount} second{'s' if amount != 1 else ''}"


def assess(bits: float) -> Strength:
    # On average an attacker finds the password after trying half of the space.
    average_guesses = 2 ** (bits - 1)
    estimates = tuple(
        Estimate(name, human_time(average_guesses / rate)) for name, rate in SCENARIOS
    )
    if bits < 50:
        label, level = "Weak", "weak"
    elif bits < 70:
        label, level = "Fair", "fair"
    elif bits < 100:
        label, level = "Strong", "strong"
    else:
        label, level = "Very strong", "very-strong"
    explanation = (
        f"This password was chosen at random among about 2^{bits:.0f} equally likely "
        "possibilities, so the only way to find it is to try them one by one. "
        "It is not based on words or patterns that guessing tools try first."
    )
    return Strength(round(bits, 1), label, level, estimates, explanation)
