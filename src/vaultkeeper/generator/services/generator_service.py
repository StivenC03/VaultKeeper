"""PasswordGenerator: the context of the Strategy pattern."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from vaultkeeper.generator.domain.strategies import (
    GenerationStrategy,
    InvalidOptions,
    Passphrase,
    RandomCharacters,
)
from vaultkeeper.generator.domain.strength import Strength, assess


@dataclass(frozen=True)
class GeneratedPassword:
    value: str
    kind: str
    strength: Strength


class PasswordGenerator:
    """Knows only the GenerationStrategy interface; strategies are chosen by name.

    A new kind of generator is a new strategy class registered here, without
    changing this class or the page (Open/Closed principle, QAS-6).
    """

    def __init__(self, strategies: Iterable[GenerationStrategy] | None = None) -> None:
        chosen = list(strategies) if strategies is not None else [RandomCharacters(), Passphrase()]
        self._strategies = {s.name: s for s in chosen}

    @property
    def kinds(self) -> list[str]:
        return list(self._strategies)

    def generate(self, kind: str, options: object) -> GeneratedPassword:
        strategy = self._strategies.get(kind)
        if strategy is None:
            raise InvalidOptions("Unknown kind of password.")
        value = strategy.generate(options)
        return GeneratedPassword(value, kind, assess(strategy.entropy_bits(options)))
