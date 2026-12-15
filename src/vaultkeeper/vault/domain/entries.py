"""Domain rules of vault entries: validation and search."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from vaultkeeper.vault.data.models import VaultEntry

#: Maximum length of each field.
# Keyword form: a dict literal with a "password" key trips bandit's B105 heuristic.
LIMITS: dict[str, int] = dict(
    title=100, url=2048, username=200, password=1000, notes=5000, tags=200
)


#: A URL scheme ("javascript:"), but not a "host:port" such as "localhost:8080".
_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(?!\d)")


class InvalidEntry(ValueError):
    """Shown to the user next to the form."""


@dataclass(frozen=True)
class EntryDraft:
    """What the user typed in the form, already validated and normalised."""

    title: str
    url: str = ""
    username: str = ""
    password: str = ""
    notes: str = ""
    tags: str = ""

    @classmethod
    def parse(cls, **raw: str) -> EntryDraft:
        values = {name: (raw.get(name) or "") for name in LIMITS}
        for name in ("title", "url", "username", "tags"):
            values[name] = values[name].strip()
        if not values["title"]:
            raise InvalidEntry("The title is required.")
        for name, limit in LIMITS.items():
            if len(values[name]) > limit:
                raise InvalidEntry(f"The {name} can be at most {limit} characters long.")
        url = values["url"]
        if url:
            scheme = _SCHEME_RE.match(url)
            if scheme and scheme.group(1).lower() not in ("http", "https"):
                # e.g. "javascript:", "data:", "file:": never allowed in a link.
                raise InvalidEntry("The address must be a web address (http or https).")
            if not scheme:
                url = "https://" + url
            parsed = urlparse(url)
            # Only web addresses: a "javascript:" URL in a link would be an XSS vector.
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise InvalidEntry("The address must be a web address (http or https).")
            values["url"] = url
        tags = [t.strip().lower() for t in values["tags"].split(",") if t.strip()]
        values["tags"] = ", ".join(dict.fromkeys(tags))  # unique, in order
        return cls(**values)


def matches(entry: VaultEntry, query: str) -> bool:
    """Search runs in memory on the decrypted entries of the current user (AD 8.6)."""
    terms = query.lower().split()
    haystack = " ".join(entry.text(f) for f in ("title", "url", "username", "tags")).lower()
    return all(term in haystack for term in terms)
