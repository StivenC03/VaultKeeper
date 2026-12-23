"""QAS-1 Confidentiality: no plaintext secret in a real database dump or backup.

Creates a user with a known master password, TOTP seed and vault entry, then
takes a pg_dump of the validation database and an encrypted backup (same pipe as
scripts/backup.sh) and searches both for every known secret. The dump stays in
validation/.tmp (git-ignored); only the counts are saved.

    .venv\\Scripts\\python validation\\qas1_dump.py
"""

from __future__ import annotations

import json
import subprocess
import time

import stack
import vkclient


def main() -> None:
    user = f"dump-{int(time.time())}"
    seed = vkclient.Client(stack.HOST_URL).register(user)
    client = vkclient.Client(stack.HOST_URL)
    vkclient.wait_next_totp_step()
    assert client.login(user, seed)
    secrets = {
        "master_password": vkclient.STRONG_PASSWORD,
        "totp_seed": seed,
        "entry_password": "Dump-Check-Entry-Password-77",
        "entry_notes": "Dump check private note 5531",
        "entry_title": "Dump check title Zeta",
    }
    r = client.new_entry(secrets["entry_title"], secrets["entry_password"], secrets["entry_notes"])
    assert r.status_code == 303

    dump = subprocess.run(["docker", "exec", stack.DB_CONTAINER, "pg_dump", "-U", "vaultkeeper_owner",
                           "vaultkeeper"], capture_output=True, check=True).stdout
    stack.TMP.mkdir(exist_ok=True)
    (stack.TMP / "dump.sql").write_bytes(dump)
    backup = subprocess.run([*stack.COMPOSE, "exec", "-T", "app", "vaultkeeper", "encrypt-backup"],
                            input=dump, capture_output=True, check=True).stdout
    (stack.TMP / "backup.vkbak").write_bytes(backup)

    found_dump = {k: dump.count(v.encode()) for k, v in secrets.items()}
    found_backup = {k: backup.count(v.encode()) for k, v in secrets.items()}
    result = {
        "scenario": "QAS-1: grep of known secrets in a real pg_dump and in an encrypted backup",
        "dump_bytes": len(dump),
        "backup_bytes": len(backup),
        "username_in_dump": dump.count(user.encode()),
        "occurrences_in_dump": found_dump,
        "occurrences_in_backup": found_backup,
        "target": "0 plaintext secrets",
    }
    result["met"] = sum(found_dump.values()) == 0 and sum(found_backup.values()) == 0
    stack.save("qas1_dump.json", result)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
