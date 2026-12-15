"""Fixed-window rate limiting with counters kept in PostgreSQL.

A minor decision of the AD (docs/adr/0008): PostgreSQL instead of Redis keeps
the deployment to two containers. The limiter uses its own short transaction,
so a refused request is still counted even though the request is aborted.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

from sqlalchemy import Integer, String, delete, select
from sqlalchemy.orm import Mapped, mapped_column

from vaultkeeper.core.db import Base, SessionFactory


class RateLimiter(Protocol):
    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        """Count one request for ``key``; return False when the limit is exceeded."""
        ...


class RateLimitCounter(Base):
    __tablename__ = "rate_limit_counters"

    key: Mapped[str] = mapped_column(String(200), primary_key=True)
    window_start: Mapped[int] = mapped_column(Integer, primary_key=True)
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class SqlRateLimiter:
    def __init__(self, session_factory: SessionFactory, clock: Callable[[], float] = time.time):
        self._session_factory = session_factory
        self._clock = clock

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        window = int(self._clock()) // window_seconds * window_seconds
        with self._session_factory.begin() as db:
            dialect = db.get_bind().dialect.name
            if dialect == "postgresql":
                from sqlalchemy.dialects.postgresql import insert
            else:
                from sqlalchemy.dialects.sqlite import insert
            stmt = insert(RateLimitCounter).values(key=key, window_start=window, count=1)
            stmt = stmt.on_conflict_do_update(
                index_elements=[RateLimitCounter.key, RateLimitCounter.window_start],
                set_={"count": RateLimitCounter.count + 1},
            )
            db.execute(stmt)
            # Old windows of this key are useless: drop them to keep the table small.
            db.execute(
                delete(RateLimitCounter).where(
                    RateLimitCounter.key == key, RateLimitCounter.window_start < window
                )
            )
            count = db.scalar(
                select(RateLimitCounter.count).where(
                    RateLimitCounter.key == key, RateLimitCounter.window_start == window
                )
            )
        return (count or 0) <= limit


class InMemoryRateLimiter:
    """Test double with the same behaviour as the SQL limiter."""

    def __init__(self, clock: Callable[[], float] = time.time) -> None:
        self._counts: dict[tuple[str, int], int] = {}
        self._clock = clock

    def hit(self, key: str, limit: int, window_seconds: int) -> bool:
        window = int(self._clock()) // window_seconds * window_seconds
        self._counts[(key, window)] = self._counts.get((key, window), 0) + 1
        return self._counts[(key, window)] <= limit
