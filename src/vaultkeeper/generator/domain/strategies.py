"""Password generation strategies (Strategy pattern, FR-05).

Every strategy draws from the operating system's CSPRNG (``secrets``) with a
uniform distribution, so the output has no human structure for learning-based
guessers to exploit, and its entropy can be computed exactly.
"""

from __future__ import annotations

import math
import secrets
import string
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Protocol

SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"
#: Characters easily confused when read or typed by hand.
AMBIGUOUS = set("Il1O0o")
WORDLIST = Path(__file__).with_name("data") / "wordlist.txt"


class InvalidOptions(ValueError):
    """Shown to the user next to the generator form."""


@dataclass(frozen=True)
class CharacterOptions:
    length: int = 20
    lowercase: bool = True
    uppercase: bool = True
    digits: bool = True
    symbols: bool = True
    avoid_ambiguous: bool = False

    def classes(self) -> list[str]:
        chosen = []
        if self.lowercase:
            chosen.append(string.ascii_lowercase)
        if self.uppercase:
            chosen.append(string.ascii_uppercase)
        if self.digits:
            chosen.append(string.digits)
        if self.symbols:
            chosen.append(SYMBOLS)
        if self.avoid_ambiguous:
            chosen = ["".join(c for c in cls if c not in AMBIGUOUS) for cls in chosen]
        return chosen

    def validate(self) -> None:
        if not 8 <= self.length <= 128:
            raise InvalidOptions("The length must be between 8 and 128 characters.")
        if not self.classes():
            raise InvalidOptions("Choose at least one kind of character.")


@dataclass(frozen=True)
class PassphraseOptions:
    words: int = 6
    separator: str = "-"
    capitalize: bool = False
    add_number: bool = False

    def validate(self) -> None:
        if not 4 <= self.words <= 12:
            raise InvalidOptions("A passphrase must have between 4 and 12 words.")
        if self.separator not in ("-", " ", ".", "_", ""):
            raise InvalidOptions("Choose one of the proposed separators.")


def _expect[T](options: object, kind: type[T]) -> T:
    if not isinstance(options, kind):  # programming error: wrong options for the strategy
        raise TypeError(f"expected {kind.__name__}, got {type(options).__name__}")
    return options


class GenerationStrategy(Protocol):
    name: str

    def generate(self, options: object) -> str: ...

    def entropy_bits(self, options: object) -> float: ...


class RandomCharacters:
    """Each character drawn uniformly from the chosen alphabet: H = L * log2|A|."""

    name = "characters"

    def generate(self, options: object) -> str:
        options = _expect(options, CharacterOptions)
        options.validate()
        classes = options.classes()
        alphabet = "".join(classes)
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(options.length))
            # Rejection sampling: retry until every chosen class appears, which keeps
            # the accepted outputs uniformly distributed among themselves.
            if options.length < len(classes) or all(
                any(c in cls for c in password) for cls in classes
            ):
                return password

    def entropy_bits(self, options: object) -> float:
        options = _expect(options, CharacterOptions)
        return options.length * math.log2(len("".join(options.classes())))


@cache
def load_wordlist(path: Path = WORDLIST) -> tuple[str, ...]:
    words = [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if len(set(words)) != len(words):  # pragma: no cover - corrupted list
        raise ValueError("the word list contains duplicates")
    return tuple(words)


class Passphrase:
    """Words drawn uniformly from a list of 7,776: about 12.9 bits per word."""

    name = "passphrase"

    def __init__(self, words: tuple[str, ...] | None = None) -> None:
        self._words = words or load_wordlist()

    def generate(self, options: object) -> str:
        options = _expect(options, PassphraseOptions)
        options.validate()
        chosen = [secrets.choice(self._words) for _ in range(options.words)]
        if options.capitalize:
            chosen = [w.capitalize() for w in chosen]
        if options.add_number:
            chosen.append(str(secrets.randbelow(100)))
        return options.separator.join(chosen)

    def entropy_bits(self, options: object) -> float:
        options = _expect(options, PassphraseOptions)
        bits = options.words * math.log2(len(self._words))
        return bits + (math.log2(100) if options.add_number else 0.0)
