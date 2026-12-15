"""Hash chain of the audit log: mac_i = HMAC_k(mac_{i-1} || canonical(record_i))."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

#: "Previous MAC" of the first record of the chain.
GENESIS = "0" * 64


@dataclass(frozen=True)
class RecordContent:
    occurred_at: datetime
    event: str
    user_id: UUID | None
    ip: str
    user_agent: str
    details: str  # canonical JSON

    def canonical(self) -> bytes:
        occurred = self.occurred_at
        if occurred.tzinfo is None:  # SQLite returns naive datetimes (stored as UTC)
            occurred = occurred.replace(tzinfo=UTC)
        payload = [
            occurred.astimezone(UTC).isoformat(timespec="microseconds"),
            self.event,
            str(self.user_id) if self.user_id else "",
            self.ip,
            self.user_agent,
            self.details,
        ]
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode()


def canonical_details(details: dict[str, str]) -> str:
    return json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def chain_mac(key: bytes, previous_mac: str, content: RecordContent) -> str:
    return hmac.new(
        key, previous_mac.encode() + b"|" + content.canonical(), hashlib.sha256
    ).hexdigest()


@dataclass(frozen=True)
class VerificationResult:
    records: int
    #: Position (1-based) and id of the first record whose MAC does not match.
    first_broken_index: int | None = None
    first_broken_id: int | None = None

    @property
    def ok(self) -> bool:
        return self.first_broken_index is None
