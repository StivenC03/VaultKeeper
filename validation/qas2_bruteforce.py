"""QAS-2 Resistance: online guessing of a master password.

1,000 distinct guesses for one account, sent as fast as possible from 4
attacker containers (4 IPs, 250 guesses each); the real password is guess #600.
Then the owner tries to log in (password + TOTP) every 20 s from the host until
it works. Target: <= 10 wrong passwords evaluated per 15 min, no takeover,
owner back within 15 min.

    .venv\\Scripts\\python validation\\qas2_bruteforce.py
"""

from __future__ import annotations

import collections
import json
import shutil
import time

import stack
import vkclient

ATTACKERS, PER_ATTACKER, CORRECT_AT = 4, 250, 600


def main() -> None:
    shutil.rmtree(stack.TMP / "attack", ignore_errors=True)
    victim = f"victim-{int(time.time())}"
    seed = vkclient.Client(stack.HOST_URL).register(victim)
    vkclient.wait_next_totp_step()

    t_start = time.time()
    for k in range(ATTACKERS):
        stack.run_client(f"vkval-attacker-{k}", "attack_client.py", victim,
                         str(k * PER_ATTACKER), str(PER_ATTACKER), str(CORRECT_AT), f"a{k}")
    while len(list((stack.TMP / "attack").glob("*.json"))) < ATTACKERS:
        time.sleep(1)
    t_end = time.time()

    attempts = []
    for path in sorted((stack.TMP / "attack").glob("*.json")):
        attempts += [{**a, "ip": path.stem} for a in json.loads(path.read_text())]
    attempts.sort(key=lambda a: a["t"])
    outcomes = collections.Counter(a["outcome"] for a in attempts)
    first_locked = next((a["t"] for a in attempts if a["outcome"] == "locked"), None)
    correct = next(a for a in attempts if a["correct_password"])
    print(f"attack finished in {t_end - t_start:.1f} s: {dict(outcomes)}")

    # The owner retries until the lock expires.
    owner_tries = []
    unlocked_at = None
    while time.time() - t_end < 20 * 60:
        client = vkclient.Client(stack.HOST_URL, "vk-owner")
        r = client.login_password(victim, vkclient.STRONG_PASSWORD)
        ok = r.status_code == 303 and client.second_factor(seed).status_code == 303
        owner_tries.append({"t": time.time(), "status": r.status_code, "ok": ok,
                            "locked": vkclient.LOCKED_TEXT in r.text})
        if ok:
            unlocked_at = time.time()
            break
        time.sleep(20)

    result = {
        "scenario": f"QAS-2: {ATTACKERS * PER_ATTACKER} distinct guesses from {ATTACKERS} IPs, "
                    f"as fast as possible; real password at guess #{CORRECT_AT}",
        "attack_duration_s": t_end - t_start,
        "outcomes": dict(outcomes),
        "wrong_passwords_evaluated": outcomes.get("wrong_password", 0),
        "accepted_guesses": outcomes.get("ACCEPTED", 0),
        "real_password_guess_outcome": correct["outcome"],
        "lock_started_after_s": (first_locked - t_start) if first_locked else None,
        "owner_back_after_s_from_lock": (unlocked_at - first_locked) if unlocked_at and first_locked else None,
        "owner_back_after_s_from_attack_end": (unlocked_at - t_end) if unlocked_at else None,
        "owner_tries": len(owner_tries),
        "target": "<= 10 wrong passwords per 15 min; no takeover; owner back within 15 min",
    }
    result["met"] = (result["wrong_passwords_evaluated"] <= 10 and result["accepted_guesses"] == 0
                     and unlocked_at is not None and (unlocked_at - (first_locked or t_end)) <= 15 * 60)
    result["raw_attempts"] = attempts
    result["raw_owner_tries"] = owner_tries
    stack.save("qas2_bruteforce.json", result)
    print(json.dumps({k: v for k, v in result.items() if not k.startswith("raw")}, indent=2))


if __name__ == "__main__":
    main()
