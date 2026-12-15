"""Lockout rules (QAS-2, AD Section 4.4).

* Counters are per account; repeated submissions of the same wrong password
  count once (keyed fingerprint), as recommended by Tian et al.
* Locks are temporary and progressive, capped at 15 minutes so that the owner
  can always log in again within 15 minutes; NIST allows at most 100
  consecutive failures, we stay far below.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta


@dataclass(frozen=True)
class LockoutRules:
    max_failures: int = 10
    window: timedelta = timedelta(minutes=15)
    #: Duration of the 1st, 2nd, 3rd... lock within ``history``; the last one repeats.
    durations: tuple[timedelta, ...] = field(
        default=(timedelta(minutes=5), timedelta(minutes=10), timedelta(minutes=15))
    )
    history: timedelta = timedelta(hours=24)

    def lock_duration(self, previous_locks: int) -> timedelta:
        return self.durations[min(previous_locks, len(self.durations) - 1)]
