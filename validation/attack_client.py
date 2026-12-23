"""One attacker machine of the QAS-2 brute-force test (runs in a client container).

    python attack_client.py <victim> <first> <count> <correct_at> <tag>

Sends <count> distinct password guesses for <victim> as fast as possible;
guess number <correct_at> (global index, -1 for none) is the real password,
to show that it is refused while the account is locked.
Writes .tmp/attack/<tag>.json.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from vkclient import LOCKED_TEXT, STRONG_PASSWORD, Client

BASE = "https://app:8443"


def main() -> None:
    victim, first, count, correct_at, tag = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
    client = Client(BASE, f"vk-attacker-{tag}")
    token = client.csrf(client.get("/login"))
    results = []
    for i in range(first, first + count):
        password = STRONG_PASSWORD if i == correct_at else f"guess-{i:04d}-Wrong!"
        r = client.login_password(victim, password, token)
        if r.status_code == 429:
            outcome = "rate_limited"
        elif r.status_code == 303:
            outcome = "ACCEPTED"
        elif LOCKED_TEXT in r.text:
            outcome = "locked"
        elif r.status_code == 401:
            outcome = "wrong_password"
        else:
            outcome = f"other_{r.status_code}"
        results.append({"i": i, "t": time.time(), "status": r.status_code, "outcome": outcome,
                        "correct_password": i == correct_at})
    out = Path("/work/.tmp/attack")
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{tag}.json").write_text(json.dumps(results))


if __name__ == "__main__":
    main()
