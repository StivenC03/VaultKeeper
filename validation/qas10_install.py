"""QAS-10 Installability: running in <= 10 min with <= 3 commands.

Clones the repository (branch main) into a fresh temporary folder and times the
two documented commands until the app is healthy:
    bash scripts/init_secrets.sh
    docker compose up --build -d
The image is built WITHOUT the Docker build cache (`build --no-cache` before
`up`), as on a machine that never built VaultKeeper; only the two base images
(python:3.12-slim, postgres:17-alpine) may already be present locally.
A small override changes only the port (9543) and the image tag, so the run
does not collide with the normal deployment. Everything is removed at the end.

    .venv\\Scripts\\python validation\\qas10_install.py [repository-url-or-path]
"""

from __future__ import annotations

import json
import shutil
import subprocess
import os
import sys
import tempfile
import time
from pathlib import Path

import stack

PROJECT = "vkfresh"
OVERRIDE = """services:
  migrate:
    image: vaultkeeper-app:fresh-install
  app:
    image: vaultkeeper-app:fresh-install
    ports: !override
      - "9543:8443"
"""


# On Windows "bash" may be WSL: use Git Bash, as the README says.
BASH = next((p for p in (r"C:\Program Files\Git\bin\bash.exe",) if os.name == "nt" and Path(p).exists()), "bash")


def timed(cmd: list[str], cwd: Path) -> float:
    t0 = time.perf_counter()
    subprocess.run(cmd, cwd=cwd, check=True, capture_output=True)  # bytes: Docker output is not cp1252
    return time.perf_counter() - t0


def main() -> None:
    source = sys.argv[1] if len(sys.argv) > 1 else str(stack.ROOT)
    work = Path(tempfile.mkdtemp(prefix="vk-fresh-"))
    repo = work / "VaultKeeper"
    (work / "override.yaml").write_text(OVERRIDE)
    compose = ["docker", "compose", "-p", PROJECT, "-f", "compose.yaml", "-f", str(work / "override.yaml")]
    steps = {}
    try:
        t_start = time.perf_counter()
        steps["git_clone_s"] = timed(["git", "clone", "--branch", "main", "--depth", "1", source, str(repo)], work)
        steps["init_secrets_s"] = timed([BASH, "scripts/init_secrets.sh"], repo)
        steps["build_no_cache_s"] = timed([*compose, "build", "--no-cache"], repo)
        steps["compose_up_s"] = timed([*compose, "up", "--build", "-d"], repo)
        steps["until_healthy_s"] = stack.wait_healthy(600, f"{PROJECT}-app-1")
        total = time.perf_counter() - t_start
        import requests
        home = requests.get("https://localhost:9543/", verify=False, timeout=10).status_code
    finally:
        subprocess.run([*compose, "down", "-v", "--rmi", "local"], cwd=repo, capture_output=True)
        subprocess.run(["docker", "image", "rm", "-f", "vaultkeeper-app:fresh-install"], capture_output=True)
        shutil.rmtree(work, ignore_errors=True)

    result = {
        "scenario": "QAS-10: fresh clone of main, documented commands, build without cache",
        "commands": ["bash scripts/init_secrets.sh", "docker compose up --build -d"],
        "steps_s": {k: round(v, 1) for k, v in steps.items()},
        "total_from_clone_to_healthy_s": round(total, 1),
        "home_page_status": home,
        "note": "same PC as the other measurements; base images already downloaded",
        "target": "running in <= 10 min with <= 3 commands",
    }
    result["met"] = total <= 600 and home == 200
    stack.save("qas10_install.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings()
    main()
