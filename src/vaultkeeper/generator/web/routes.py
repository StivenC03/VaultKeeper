"""Password generator page (FR-05, FR-08).

Options travel in the query string (they are not secret); the generated
password appears only in the body of the response, which is never cached.
"""

from __future__ import annotations

from fastapi import Query, Request

from vaultkeeper.core.security.pipeline import PROTECTED, secured_router
from vaultkeeper.core.web.templating import render
from vaultkeeper.generator.domain.strategies import (
    CharacterOptions,
    InvalidOptions,
    PassphraseOptions,
)
from vaultkeeper.generator.services import PasswordGenerator

router = secured_router(PROTECTED)
generator = PasswordGenerator()

SEPARATORS = {"dash": "-", "space": " ", "dot": ".", "underscore": "_", "none": ""}


@router.get("/generator")
def generator_page(
    request: Request,
    kind: str = Query("characters", pattern="^(characters|passphrase)$"),
    submitted: bool = Query(False),
    length: int = Query(20),
    lowercase: bool = Query(False),
    uppercase: bool = Query(False),
    digits: bool = Query(False),
    symbols: bool = Query(False),
    avoid_ambiguous: bool = Query(False),
    words: int = Query(6),
    separator: str = Query("dash"),
    capitalize: bool = Query(False),
    add_number: bool = Query(False),
):
    if not submitted:  # first visit: sensible defaults with every character class
        lowercase = uppercase = digits = symbols = True
    characters = CharacterOptions(
        length=length,
        lowercase=lowercase,
        uppercase=uppercase,
        digits=digits,
        symbols=symbols,
        avoid_ambiguous=avoid_ambiguous,
    )
    passphrase = PassphraseOptions(
        words=words,
        separator=SEPARATORS.get(separator, "?"),
        capitalize=capitalize,
        add_number=add_number,
    )
    context = {
        "kind": kind,
        "characters": characters,
        "passphrase": passphrase,
        "separator": separator,
        "result": None,
        "messages": [],
    }
    try:
        context["result"] = generator.generate(
            kind, characters if kind == "characters" else passphrase
        )
    except InvalidOptions as exc:
        context["messages"] = [{"level": "error", "text": str(exc)}]
    return render(request, "generator/index.html", context)
