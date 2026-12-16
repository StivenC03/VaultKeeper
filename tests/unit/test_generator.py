"""Unit tests of the password generator (Strategy pattern) and of the strength estimate."""

from __future__ import annotations

import math
import string
from collections import Counter

import pytest

from vaultkeeper.generator.domain.strategies import (
    AMBIGUOUS,
    SYMBOLS,
    CharacterOptions,
    InvalidOptions,
    Passphrase,
    PassphraseOptions,
    RandomCharacters,
    load_wordlist,
)
from vaultkeeper.generator.domain.strength import assess, human_time
from vaultkeeper.generator.services import PasswordGenerator


def test_random_characters_respects_length_and_classes():
    strategy = RandomCharacters()
    for _ in range(50):
        pw = strategy.generate(CharacterOptions(length=12, symbols=False))
        assert len(pw) == 12 and not set(pw) & set(SYMBOLS)
        assert any(c.islower() for c in pw) and any(c.isupper() for c in pw)
        assert any(c.isdigit() for c in pw)


def test_ambiguous_characters_can_be_excluded():
    pw = RandomCharacters().generate(CharacterOptions(length=128, avoid_ambiguous=True))
    assert not set(pw) & AMBIGUOUS


def test_character_entropy_is_length_times_log2_alphabet():
    options = CharacterOptions(
        length=20, lowercase=True, uppercase=False, digits=False, symbols=False
    )
    assert RandomCharacters().entropy_bits(options) == pytest.approx(20 * math.log2(26))


def test_characters_are_drawn_without_obvious_bias():
    pw = RandomCharacters().generate(
        CharacterOptions(length=128, uppercase=False, digits=False, symbols=False)
    )
    counts = Counter(pw)
    assert set(counts) <= set(string.ascii_lowercase) and max(counts.values()) < 20


@pytest.mark.parametrize(
    "options",
    [
        CharacterOptions(length=7),
        CharacterOptions(length=129),
        CharacterOptions(lowercase=False, uppercase=False, digits=False, symbols=False),
    ],
)
def test_invalid_character_options_are_refused(options):
    with pytest.raises(InvalidOptions):
        RandomCharacters().generate(options)


def test_wordlist_has_7776_unique_words():
    words = load_wordlist()
    assert len(words) == 7776 == len(set(words))
    assert all(w.isalpha() and w.islower() and 4 <= len(w) <= 8 for w in words)


def test_passphrase_uses_words_from_the_list():
    strategy = Passphrase()
    options = PassphraseOptions(words=5, separator=".", capitalize=True, add_number=True)
    phrase = strategy.generate(options)
    *words, number = phrase.split(".")
    assert len(words) == 5 and number.isdigit()
    assert all(w.lower() in load_wordlist() and w[0].isupper() for w in words)
    expected = 5 * math.log2(7776) + math.log2(100)
    assert strategy.entropy_bits(options) == pytest.approx(expected)


@pytest.mark.parametrize("options", [PassphraseOptions(words=3), PassphraseOptions(separator="x")])
def test_invalid_passphrase_options_are_refused(options):
    with pytest.raises(InvalidOptions):
        Passphrase().generate(options)


def test_generator_delegates_to_the_chosen_strategy():
    generator = PasswordGenerator()
    assert generator.kinds == ["characters", "passphrase"]
    result = generator.generate("passphrase", PassphraseOptions(words=4))
    assert result.kind == "passphrase" and result.value.count("-") == 3
    with pytest.raises(InvalidOptions):
        generator.generate("emoji", CharacterOptions())


def test_a_new_strategy_needs_no_change_to_the_generator():
    """Open/Closed principle (QAS-6)."""

    class Pin:
        name = "pin"

        def generate(self, options):
            return "1234"

        def entropy_bits(self, options):
            return 13.3

    result = PasswordGenerator([Pin()]).generate("pin", None)
    assert result.value == "1234" and result.strength.level == "weak"


def test_strength_levels_and_times():
    assert assess(30).level == "weak" and assess(60).level == "fair"
    assert assess(80).level == "strong" and assess(130).level == "very-strong"
    assert human_time(0.5) == "less than a second"
    assert human_time(90) == "about 2 minutes"
    assert human_time(3 * 86400) == "about 3 days"
    assert human_time(1e30) == "longer than the age of the universe"
