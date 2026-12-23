"""QAS-12 Recoverability: the app process is killed (SIGKILL) while a user is
saving vault entries.

A writer saves entries "crash-<n>" in a loop; after a few seconds the app
uvicorn process receives SIGKILL (see crash_app). The script measures the time until /health answers
again and until Docker reports the container "healthy", then checks that every
entry the server had confirmed (303) before the crash is still in the vault.
Target: back in <= 30 s; 0 committed changes lost.

    .venv\\Scripts\\python validation\\qas12_crash.py
"""

from __future__ import annotations

import json
import re
import threading
import time

import requests

import stack
import vkclient


def crash_app() -> None:
    """SIGKILL to the uvicorn process itself, from the Docker VM (not through the
    Docker API). `docker kill` counts as a manual stop, so Docker would NOT apply
    the restart policy; a real crash (segfault, OOM kill) is simulated this way."""
    pid = stack.run(["docker", "inspect", "-f", "{{.State.Pid}}", stack.APP_CONTAINER]).stdout.strip()
    stack.run(["docker", "run", "--rm", "--privileged", "--pid=host",
               "public.ecr.aws/docker/library/alpine:3", "kill", "-9", pid])


class Writer(threading.Thread):
    def __init__(self, client: vkclient.Client) -> None:
        super().__init__(daemon=True)
        self.client = client
        self.confirmed: list[tuple[int, float]] = []
        self.failed: list[tuple[int, float, str]] = []
        self.stop = threading.Event()

    def run(self) -> None:
        n = 0
        while not self.stop.is_set():
            n += 1
            try:
                r = self.client.new_entry(f"crash-{n:05d}", f"Crash-Test-Secret-{n:05d}")
                if r.status_code == 303 and "saved=1" in r.headers.get("location", ""):
                    self.confirmed.append((n, time.time()))
                else:
                    self.failed.append((n, time.time(), str(r.status_code)))
                time.sleep(0.15)  # stay below the 300 requests/min rate limit
            except (requests.RequestException, RuntimeError) as exc:  # down, or 429 page
                self.failed.append((n, time.time(), type(exc).__name__))
                time.sleep(0.1)


def main() -> None:
    user = f"recovery-{int(time.time())}"
    seed = vkclient.Client(stack.HOST_URL).register(user)
    client = vkclient.Client(stack.HOST_URL)
    vkclient.wait_next_totp_step()
    assert client.login(user, seed)

    writer = Writer(client)
    writer.start()
    time.sleep(4)
    t_kill = time.time()
    crash_app()
    confirmed_before_kill = [n for n, t in writer.confirmed if t <= t_kill]

    t_http = t_healthy = None
    while time.time() - t_kill < 180:
        if t_http is None:
            try:
                if requests.get(stack.HOST_URL + "/health", verify=False, timeout=1).status_code == 200:
                    t_http = time.time()
            except requests.RequestException:
                pass
        if t_healthy is None and stack.health_status() == "healthy" and t_http:
            t_healthy = time.time()
        if t_http and t_healthy:
            break
        time.sleep(0.1)
    time.sleep(2)
    writer.stop.set()
    writer.join(timeout=30)

    # Every confirmed entry must be in the vault (the old session is still valid:
    # sessions live in PostgreSQL, not in the process).
    page = client.get("/vault", params={"q": "crash-"})
    if page.status_code != 200:
        client = vkclient.Client(stack.HOST_URL)
        vkclient.wait_next_totp_step()
        client.login(user, seed)
        page = client.get("/vault", params={"q": "crash-"})
    present = {int(m) for m in re.findall(r"crash-(\d{5})", page.text)}
    confirmed_all = [n for n, _ in writer.confirmed]
    lost = [n for n in confirmed_all if n not in present]
    restart_count = stack.run(["docker", "inspect", "-f", "{{.RestartCount}}", stack.APP_CONTAINER]).stdout.strip()

    result = {
        "scenario": "QAS-12: SIGKILL to the app process (uvicorn, PID 1 of the container) while entries are being saved",
        "restart_policy": "unless-stopped",
        "docker_restart_count": restart_count,
        "http_back_after_s": (t_http - t_kill) if t_http else None,
        "docker_healthy_after_s": (t_healthy - t_kill) if t_healthy else None,
        "entries_confirmed_before_kill": len(confirmed_before_kill),
        "entries_confirmed_total": len(confirmed_all),
        "last_confirmed_before_kill": max(confirmed_before_kill) if confirmed_before_kill else None,
        "requests_failed_during_outage": len(writer.failed),
        "confirmed_entries_lost": lost,
        "unconfirmed_entries_found": sorted(present - set(confirmed_all)),
        "target": "back in <= 30 s; 0 committed changes lost",
    }
    result["met"] = bool(t_http and t_http - t_kill <= 30 and not lost)
    stack.save("qas12_crash.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
