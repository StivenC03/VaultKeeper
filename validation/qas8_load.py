"""QAS-8 Time behaviour: 20 users log in at the same instant; p95 <= 1.5 s,
memory of the password hashing bounded (4 x 64 MiB = 256 MiB).

Each user runs in its own container (own IP, like 20 real machines: the login
rate limit is per IP). WAVES waves of 20 simultaneous logins, INTERVAL seconds
apart (TOTP codes cannot be replayed within a 30 s step). `docker stats`
samples the memory of the app container during the whole test.

    .venv\\Scripts\\python validation\\qas8_load.py
"""

from __future__ import annotations

import json
import re
import shutil
import statistics
import subprocess
import threading
import time

import stack

USERS, WAVES, INTERVAL = 20, 6, 35.0
UNITS = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "kB": 1000, "MB": 1000**2, "GB": 1000**3}


def to_mib(text: str) -> float:
    m = re.match(r"([\d.]+)\s*([A-Za-z]+)", text.strip())
    return float(m.group(1)) * UNITS[m.group(2)] / 1024**2


class MemorySampler(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.samples: list[tuple[float, float]] = []
        self.stop = threading.Event()

    def run(self) -> None:
        proc = subprocess.Popen(
            ["docker", "stats", stack.APP_CONTAINER, "--format", "{{.MemUsage}}"],
            stdout=subprocess.PIPE, text=True)
        for line in proc.stdout:
            line = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line).strip()
            if "/" in line:
                self.samples.append((time.time(), to_mib(line.split("/")[0])))
            if self.stop.is_set():
                proc.kill()
                break


def main() -> None:
    shutil.rmtree(stack.TMP / "load", ignore_errors=True)
    sampler = MemorySampler()
    sampler.start()
    time.sleep(5)
    idle = [m for _, m in sampler.samples]
    start = time.time() + 75  # registration of the 20 users + one TOTP step
    for i in range(USERS):
        stack.run_client(f"vkval-load-{i}", "load_client.py", str(i), str(start), str(WAVES), str(INTERVAL))
    end = start + (WAVES - 1) * INTERVAL + 20
    print(f"waves start in {start - time.time():.0f} s, end in {end - time.time():.0f} s")
    time.sleep(max(0, end - time.time()))
    for _ in range(60):
        if len(list((stack.TMP / "load").glob("*.json"))) == USERS:
            break
        time.sleep(2)
    sampler.stop.set()
    time.sleep(2)

    samples = []
    for path in (stack.TMP / "load").glob("*.json"):
        samples += json.loads(path.read_text())
    ok = [s for s in samples if s["ok"]]
    pw = [s["password_step_s"] for s in ok]
    full = [s["full_login_s"] for s in ok]
    during = [m for t, m in sampler.samples if start - 1 <= t <= end]
    result = {
        "scenario": "QAS-8: 20 simultaneous logins (password + TOTP), "
                    f"{WAVES} waves {INTERVAL:.0f} s apart, one container (IP) per user",
        "logins_attempted": len(samples),
        "logins_ok": len(ok),
        "failures": len(samples) - len(ok),
        "status_codes": sorted({(s["status_password"], s["status_totp"]) for s in samples}),
        "password_step_s": {
            "median": statistics.median(pw), "p95": stack.percentile(pw, 95), "max": max(pw)},
        "full_login_s": {
            "median": statistics.median(full), "p95": stack.percentile(full, 95), "max": max(full)},
        "max_start_skew_ms": max(abs(s["late_start_ms"]) for s in samples),
        "app_memory_mib": {
            "idle": statistics.median(idle) if idle else None,
            "peak_during_test": max(during) if during else None,
            "samples": len(during)},
        "target": "p95 <= 1.5 s; hashing memory <= 256 MiB",
    }
    result["met"] = result["full_login_s"]["p95"] <= 1.5 and result["failures"] == 0
    result["raw"] = samples
    stack.save("qas8_load.json", result)
    print(json.dumps({k: v for k, v in result.items() if k != "raw"}, indent=2, default=str))


if __name__ == "__main__":
    main()
