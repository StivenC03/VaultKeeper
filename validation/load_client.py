"""One simulated user of the QAS-8 load test (runs inside a client container).

    python load_client.py <index> <start_epoch> <waves> <interval_s>

Registers `load<index>` with TOTP, then at start_epoch + k*interval logs in
(password, then TOTP) and records the response times. All the containers share
the same clock, so the 20 logins of a wave start at the same instant.
Writes .tmp/load/<index>.json.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from vkclient import Client

BASE = "https://app:8443"


def main() -> None:
    index, start, waves, interval = int(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
    username = f"load{index:02d}-{int(start)}"
    seed = Client(BASE, f"vk-load-{index}").register(username)
    samples = []
    for wave in range(waves):
        client = Client(BASE, f"vk-load-{index}")
        token = client.csrf(client.get("/login"))  # page loaded before the start signal
        at = start + wave * interval
        time.sleep(max(0.0, at - time.time()))
        t0 = time.perf_counter()
        r1 = client.login_password(username, "Validation-Run-Correct-Horse-2026!", token)
        t1 = time.perf_counter()
        ok2, status2 = False, None
        if r1.status_code == 303:
            r2 = client.second_factor(seed)
            status2, ok2 = r2.status_code, r2.status_code == 303
        t2 = time.perf_counter()
        samples.append({
            "wave": wave, "scheduled": at, "late_start_ms": (time.time() - (t2 - t0) - at) * 1000,
            "password_step_s": t1 - t0, "full_login_s": t2 - t0,
            "status_password": r1.status_code, "status_totp": status2, "ok": ok2,
        })
    out = Path("/work/.tmp/load")
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{index}.json").write_text(json.dumps(samples))


if __name__ == "__main__":
    main()
