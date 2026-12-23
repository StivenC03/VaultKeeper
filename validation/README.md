# Validation: measurements of the quality attribute scenarios

Scripts and results of the measurements reported in the *Validation* chapter of the final report (Section "Measurements" and "Security Testing"). Every number in the report can be reproduced with the commands below.

## Isolated test stack

The measurements seed 1,000 users, lock accounts, kill the app and rotate the KEK, so they run on a **separate copy of the stack** (Compose project `vkval`, <https://localhost:9443>) with its own database volume, image tag and secrets (`validation/.secrets`, git-ignored). The normal deployment on port 8443 is never touched. See [`compose.validation.yaml`](compose.validation.yaml).

Load and attack clients run in small containers on the `frontend` network ([`client/Dockerfile`](client/Dockerfile)): each container has its own IP, like a separate machine, because the login rate limit is per IP.

Requirements: Docker Desktop, the project virtualenv (`.venv`, with `requests`, `pyotp`, `cryptography`, `pytest-cov`), Git Bash (for QAS-10) and optionally the `gh` CLI (CI job durations).

```powershell
.venv\Scripts\python validation\stack.py up       # secrets + build + start (waits until healthy)
.venv\Scripts\python validation\stack.py client   # builds the client image
```

## Scripts (run from the repository root)

| Scenario | Script | What it does | Result file |
|----------|--------|--------------|-------------|
| QAS-1 Confidentiality | `qas1_dump.py` | known master password, TOTP seed and entry; `pg_dump` and encrypted backup searched for them | `results/qas1_dump.json` |
| QAS-2 Resistance | `qas2_bruteforce.py` + `attack_client.py` | 1,000 distinct guesses from 4 IPs as fast as possible (real password at #600); owner retries every 20 s until unlocked | `results/qas2_bruteforce.json` |
| QAS-7 Modifiability | `qas7_kek_rotation.py` + `seed_users.py` | 1,000 users with data keys, new KEK version, timed `rotate-kek` with a `/health` probe every 0.2 s, `kek-status`, entry still readable | `results/qas7_kek_rotation.json` |
| QAS-8 Time behaviour | `qas8_load.py` + `load_client.py` | 20 users (20 containers) log in at the same instant, password + TOTP, 6 waves 35 s apart; `docker stats` memory | `results/qas8_load.json` |
| QAS-9 Usability | `qas9_usability.md` | protocol and result sheet of the hallway test (needs 5 people) | to fill in |
| QAS-10 Installability | `qas10_install.py` | fresh clone of `main`, `init_secrets.sh` + `docker compose up --build -d`, build without cache, until healthy | `results/qas10_install.json` |
| QAS-11 Testability | `qas11_coverage.py` | `pytest --cov`, coverage of `services/` and `data/`, local duration and CI job durations | `results/qas11_coverage.json`, `results/qas11_coverage_report.txt` |
| QAS-12 Recoverability | `qas12_crash.py` | SIGKILL to the app container while entries are being saved; time until `/health` answers and until `healthy`; confirmed entries still present | `results/qas12_crash.json` |
| Dynamic scan | `zap_scan.py` | OWASP ZAP baseline, unauthenticated and with a logged-in session | `results/zap/`, `results/zap_summary.json` |

Every JSON result starts with the environment of the run (OS, CPU, Docker version, commit). The summary of all results is in [`results/SUMMARY.md`](results/SUMMARY.md).

Note on QAS-8: the report planned Locust; a small Python client per container was used instead, because 20 logins from one host would share one IP and hit the per-IP login rate limit (30 requests/min) instead of measuring the hashing.

## Clean up

```powershell
.venv\Scripts\python validation\stack.py down     # stops vkval and deletes its volume
```
