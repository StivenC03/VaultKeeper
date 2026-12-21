"""Password health rules (FR-09): weak and reused passwords in the vault.

Strength is estimated with zxcvbn, which recognises dictionary words, names,
dates, keyboard patterns and common substitutions: the realistic measure for
passwords chosen by people (generated ones are measured exactly by the generator).
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from uuid import UUID

from zxcvbn import zxcvbn

from vaultkeeper.vault.data.models import VaultEntry

#: zxcvbn scores 0-4; 3 means "safely unguessable: moderate protection from offline attacks".
MIN_SCORE = 3
#: zxcvbn is slow on very long inputs; beyond this length only the first part is scored.
MAX_SCORED_LENGTH = 100


@dataclass(frozen=True)
class WeakPassword:
    entry_id: UUID
    title: str
    score: int
    crack_time: str
    warning: str
    suggestions: tuple[str, ...]


@dataclass(frozen=True)
class ReusedGroup:
    """Entries sharing the same password (the password itself is never shown here)."""

    entries: tuple[tuple[UUID, str], ...]


@dataclass(frozen=True)
class HealthReport:
    total: int
    without_password: int
    weak: tuple[WeakPassword, ...]
    reused: tuple[ReusedGroup, ...]

    @property
    def reused_entries(self) -> int:
        return sum(len(g.entries) for g in self.reused)

    @property
    def healthy(self) -> int:
        problems = {w.entry_id for w in self.weak}
        problems |= {eid for g in self.reused for eid, _ in g.entries}
        return self.total - self.without_password - len(problems)


def assess_password(entry: VaultEntry) -> WeakPassword | None:
    password = entry.text("password")
    result = zxcvbn(password[:MAX_SCORED_LENGTH], user_inputs=[entry.text("username")])
    if result["score"] >= MIN_SCORE:
        return None
    feedback = result["feedback"]
    return WeakPassword(
        entry_id=entry.id,
        title=entry.text("title"),
        score=result["score"],
        crack_time=str(result["crack_times_display"]["offline_slow_hashing_1e4_per_second"]),
        warning=feedback.get("warning") or "Easy to guess.",
        suggestions=tuple(feedback.get("suggestions") or ()),
    )


def build_report(entries: Iterable[VaultEntry]) -> HealthReport:
    entries = list(entries)
    weak = []
    groups: dict[str, list[tuple[UUID, str]]] = defaultdict(list)
    without_password = 0
    for entry in entries:
        password = entry.text("password")
        if not password:
            without_password += 1
            continue
        finding = assess_password(entry)
        if finding is not None:
            weak.append(finding)
        # Grouped by a digest so that the report structure never holds the passwords.
        digest = hashlib.sha256(password.encode()).hexdigest()
        groups[digest].append((entry.id, entry.text("title")))
    reused = tuple(
        ReusedGroup(tuple(sorted(g, key=lambda e: e[1].lower())))
        for g in groups.values()
        if len(g) > 1
    )
    weak.sort(key=lambda w: (w.score, w.title.lower()))
    return HealthReport(len(entries), without_password, tuple(weak), reused)
