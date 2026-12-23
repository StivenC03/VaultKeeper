"""QAS-7 Modifiability: KEK rotation with 1,000 users.

1. seeds 1,000 users with data keys (seed_users.py inside the app container);
2. creates a real user with a vault entry, to check it is still readable;
3. adds KEK version N+1 and recreates the app (README procedure);
4. times `vaultkeeper rotate-kek` while a probe calls /health every 0.2 s;
5. checks kek-status (0 keys on old versions) and reads the entry again.
Target: no downtime during the rotation, 1,000 users re-wrapped in <= 1 min,
0 entries re-encrypted.

    .venv\\Scripts\\python validation\\qas7_kek_rotation.py
"""

from __future__ import annotations

import json
import threading
import time

import requests

import stack
import vkclient

SEED = 1000


class Probe(threading.Thread):
    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.results: list[tuple[float, bool]] = []
        self.stop = threading.Event()

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                ok = requests.get(stack.HOST_URL + "/health", verify=False, timeout=2).status_code == 200
            except requests.RequestException:
                ok = False
            self.results.append((time.time(), ok))
            time.sleep(0.2)

    def window(self, a: float, b: float) -> dict:
        part = [ok for t, ok in self.results if a <= t <= b]
        downs = [t for t, ok in self.results if a <= t <= b and not ok]
        return {"probes": len(part), "failed": part.count(False),
                "unavailable_s": (max(downs) - min(downs) + 0.2) if downs else 0.0}


def entry_titles_visible(client: vkclient.Client, title: str) -> bool:
    page = client.get("/vault")
    return page.status_code == 200 and title in page.text


def exec_app(*args: str, stdin: str | None = None) -> str:
    return stack.compose("exec", "-T", "app", *args, input=stdin).stdout


def main() -> None:
    seeded = exec_app("python", "-", str(SEED), stdin=(stack.VALIDATION / "seed_users.py").read_text())
    print(seeded.strip())

    user = f"kekcheck-{int(time.time())}"
    seed = vkclient.Client(stack.HOST_URL).register(user)
    owner = vkclient.Client(stack.HOST_URL)
    vkclient.wait_next_totp_step()
    assert owner.login(user, seed)
    title = "Entry written before the KEK rotation"
    assert owner.new_entry(title, "Pre-Rotation-Secret-42").status_code == 303

    status_before = exec_app("vaultkeeper", "kek-status")
    new_version = stack.add_kek_version()

    probe = Probe()
    probe.start()
    t_recreate = time.time()
    stack.compose("up", "-d", "--force-recreate", "--no-deps", "app")
    stack.wait_healthy()
    t_ready = time.time()
    time.sleep(2)

    t0 = time.time()
    rotate_out = exec_app("vaultkeeper", "rotate-kek")
    t1 = time.time()
    time.sleep(2)
    probe.stop.set()
    status_after = exec_app("vaultkeeper", "kek-status")

    readable = entry_titles_visible(owner, title)  # session survived: sessions are in the DB
    if not readable:
        fresh = vkclient.Client(stack.HOST_URL)
        vkclient.wait_next_totp_step()
        readable = fresh.login(user, seed) and entry_titles_visible(fresh, title)

    old_left = sum(int(line.split(":")[1].split()[0]) for line in status_after.splitlines()
                   if line.strip().startswith("KEK v") and "current" not in line)
    result = {
        "scenario": f"QAS-7: {SEED} seeded users + 1 real user, KEK v{new_version - 1} -> v{new_version}",
        "seed_output": seeded.strip(),
        "kek_status_before": status_before.strip(),
        "rotate_kek_output": rotate_out.strip(),
        "rotate_kek_wall_clock_s": t1 - t0,
        "kek_status_after": status_after.strip(),
        "data_keys_left_on_old_versions": old_left,
        "entry_readable_after_rotation": readable,
        "availability_during_rotation": probe.window(t0, t1),
        "app_recreate_to_load_new_ring": {"healthy_after_s": t_ready - t_recreate,
                                          **probe.window(t_recreate, t_ready)},
        "target": "no downtime; 1,000 users re-wrapped in <= 60 s; 0 entries re-encrypted",
    }
    result["met"] = (t1 - t0 <= 60 and old_left == 0 and readable
                     and result["availability_during_rotation"]["failed"] == 0)
    stack.save("qas7_kek_rotation.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
