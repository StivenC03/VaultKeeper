"""Dynamic scan with the OWASP ZAP baseline (passive scan + spider).

Two runs against the validation stack, from a ZAP container on the frontend network:
  1. unauthenticated: https://app:8443
  2. authenticated: a logged-in session cookie (password + TOTP) is added to
     every request with a ZAP replacer rule, so the vault pages are scanned too.
Reports (HTML, JSON, Markdown) go to validation/results/zap/.

    .venv\\Scripts\\python validation\\zap_scan.py
"""

from __future__ import annotations

import collections
import json
import time

import stack
import vkclient

ZAP_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
OUT = stack.RESULTS / "zap"


def zap(name: str, target: str, extra: list[str]) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    # No bind mount: on Docker Desktop for Windows a mounted /zap/wrk made ZAP hang.
    # The reports are copied out of the stopped container instead.
    container = f"vkval-{name.replace('_', '-')}"
    stack.run(["docker", "rm", "-f", container], check=False)
    baseline = " ".join(["zap-baseline.py", "-t", target, "-m", "2", "-I",
                         "-r", f"{name}.html", "-J", f"{name}.json", "-w", f"{name}.md",
                         *[f"'{e}'" if " " in e else e for e in extra]])
    cmd = ["docker", "run", "--name", container, "--network", stack.NETWORK, ZAP_IMAGE,
           "bash", "-c", f"mkdir -p /zap/wrk && cd /zap/wrk && {baseline}"]
    proc = stack.run(cmd, check=False, timeout=1200)
    for ext in ("html", "json", "md"):
        stack.run(["docker", "cp", f"{container}:/zap/wrk/{name}.{ext}", str(OUT / f"{name}.{ext}")])
    stack.run(["docker", "rm", "-f", container], check=False)
    (OUT / f"{name}.log").write_text(proc.stdout + proc.stderr, encoding="utf-8")
    report = json.loads((OUT / f"{name}.json").read_text(encoding="utf-8"))
    alerts = [a for site in report.get("site", []) for a in site.get("alerts", [])]
    by_risk = collections.Counter(a["riskdesc"].split(" ")[0] for a in alerts)
    return {
        "target": target,
        "exit_code": proc.returncode,
        "alerts_by_risk": dict(by_risk),
        "alerts": [{"risk": a["riskdesc"], "name": a["name"], "instances": int(a.get("count", 0))}
                   for a in sorted(alerts, key=lambda a: -int(a["riskcode"]))],
    }


def main() -> None:
    unauth = zap("zap_baseline_unauthenticated", stack.INNER_URL, [])

    user = f"zap-{int(time.time())}"
    seed = vkclient.Client(stack.HOST_URL).register(user)
    client = vkclient.Client(stack.HOST_URL)
    vkclient.wait_next_totp_step()
    assert client.login(user, seed)
    client.new_entry("ZAP sample entry", "Zap-Sample-Secret-1", "note <b>bold?</b>")
    cookie = "; ".join(f"{c.name}={c.value}" for c in client.http.cookies)
    replacer = (
        "-config replacer.full_list(0).description=session "
        "-config replacer.full_list(0).enabled=true "
        "-config replacer.full_list(0).matchtype=REQ_HEADER "
        "-config replacer.full_list(0).matchstr=Cookie "
        "-config replacer.full_list(0).regex=false "
        f"-config replacer.full_list(0).replacement={cookie.replace(' ', '')}"
    )
    auth = zap("zap_baseline_authenticated", stack.INNER_URL + "/vault", ["-z", replacer])
    still_logged_in = client.get("/vault").status_code == 200

    result = {
        "scenario": "OWASP ZAP baseline (passive) against the validation stack",
        "zap_image": ZAP_IMAGE,
        "unauthenticated": unauth,
        "authenticated": {**auth, "session_still_valid_after_scan": still_logged_in},
    }
    stack.save("zap_summary.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
