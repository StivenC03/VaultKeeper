"""QAS-11 Testability: >= 80 % coverage of services and data access; suite <= 3 min.

Runs the whole test suite with coverage (in-memory SQLite, as `pytest` does
locally), then sums the coverage of every `services/` and `data/` package.
Also reads the duration of the `tests` job of the last CI runs on main (gh CLI).

    .venv\\Scripts\\python validation\\qas11_coverage.py
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

import stack


def ci_durations() -> list[dict]:
    try:
        runs = json.loads(subprocess.run(
            ["gh", "run", "list", "--branch", "main", "--limit", "5", "--json", "databaseId,workflowName,conclusion,createdAt"],
            cwd=stack.ROOT, capture_output=True, text=True, check=True).stdout)
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        return []
    found = []
    for run in runs:
        jobs = json.loads(subprocess.run(
            ["gh", "run", "view", str(run["databaseId"]), "--json", "jobs"],
            cwd=stack.ROOT, capture_output=True, text=True).stdout or "{}").get("jobs", [])
        for job in jobs:
            if job.get("startedAt") and job.get("completedAt"):
                from datetime import datetime
                a = datetime.fromisoformat(job["startedAt"].replace("Z", "+00:00"))
                b = datetime.fromisoformat(job["completedAt"].replace("Z", "+00:00"))
                found.append({"run": run["databaseId"], "created": run["createdAt"], "job": job["name"],
                              "conclusion": job.get("conclusion"), "duration_s": (b - a).total_seconds()})
    return found


def main() -> None:
    xml = stack.TMP / "coverage.json"
    stack.TMP.mkdir(exist_ok=True)
    python = sys.executable
    t0 = time.perf_counter()
    proc = subprocess.run(
        [python, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--cov=vaultkeeper",
         f"--cov-report=json:{xml}", "--cov-report=term"],
        cwd=stack.ROOT, capture_output=True, text=True)
    duration = time.perf_counter() - t0
    summary_line = [l for l in proc.stdout.splitlines() if " passed" in l or " failed" in l][-1:]

    data = json.loads(xml.read_text())
    groups: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for name, info in data["files"].items():
        parts = Path(name).parts
        s = info["summary"]
        for layer in ("services", "data", "domain", "web"):
            if layer in parts:
                groups[layer][0] += s["covered_lines"]
                groups[layer][1] += s["num_statements"]
    sd = [groups["services"][0] + groups["data"][0], groups["services"][1] + groups["data"][1]]
    pct = lambda c, n: round(100 * c / n, 1) if n else None
    result = {
        "scenario": "QAS-11: full suite with coverage, local run (SQLite; postgres-marked tests skipped)",
        "pytest_summary": summary_line[0].strip() if summary_line else proc.stdout[-300:],
        "pytest_exit_code": proc.returncode,
        "local_duration_s": round(duration, 1),
        "coverage_total_pct": round(data["totals"]["percent_covered"], 1),
        "coverage_services_and_data_pct": pct(*sd),
        "coverage_by_layer_pct": {k: pct(*v) for k, v in groups.items()},
        "ci_jobs_last_runs_on_main": ci_durations(),
        "target": ">= 80 % coverage of services and data access; suite <= 3 min",
    }
    result["met"] = (result["coverage_services_and_data_pct"] or 0) >= 80 and duration <= 180
    (stack.RESULTS / "qas11_coverage_report.txt").parent.mkdir(parents=True, exist_ok=True)
    (stack.RESULTS / "qas11_coverage_report.txt").write_text(proc.stdout, encoding="utf-8")
    stack.save("qas11_coverage.json", result)
    print(json.dumps({k: v for k, v in result.items() if k != "ci_jobs_last_runs_on_main"}, indent=2))


if __name__ == "__main__":
    main()
