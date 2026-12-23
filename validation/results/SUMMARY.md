# Summary of the measurements (21 December 2026)

**Environment:** Windows 11 Home, Intel Core i7-1360P (12 cores, 16 threads), 15.6 GB RAM; Docker Desktop 29.10.2 (VM: 16 CPU, 7.5 GiB), Compose v5.8.1. Validation stack built from `main` (commit `5e32eb1`), project `vkval` on port 9443. Raw data and the environment of each run are in the JSON files of this folder.

| Scenario | Target | Measured | Met |
|----------|--------|----------|-----|
| QAS-1 Confidentiality | 0 plaintext secrets in a dump | 0 occurrences of master password, TOTP seed, entry password, notes and title in a real `pg_dump` (190 KB) and in the encrypted backup | Yes |
| QAS-2 Resistance | â‰¤ 10 wrong passwords per 15 min; no takeover; back within 15 min | 1,000 guesses from 4 IPs in 6.5 s: 9 evaluated, 107 refused as locked, 884 rate-limited (429), 0 accepted; owner logged in again 5 min 8 s after the lock | Yes |
| QAS-7 Modifiability | no downtime; 1,000 users re-wrapped in â‰¤ 60 s; 0 entries re-encrypted | 1,029 data keys re-wrapped in 0.93 s (2.1 s wall clock), 0 failed health probes during `rotate-kek`, 0 keys left on KEK v1, entry still readable | Yes (*) |
| QAS-8 Time behaviour | 20 concurrent logins: p95 â‰¤ 1.5 s; hashing â‰¤ 256 MiB | 120 logins (6 waves of 20 simultaneous, password + TOTP), 0 failures; full login median 0.97 s, **p95 1.16 s**, max 1.26 s; password step p95 0.73 s; app memory 89 MiB idle, 316 MiB peak (**+227 MiB**) | Yes |
| QAS-9 Self-descriptiveness | 4 of 5 users save a generated password in â‰¤ 60 s | not measured: needs 5 people, protocol in `../qas9_usability.md` | â€“ |
| QAS-10 Installability | running in â‰¤ 10 min with â‰¤ 3 commands | 2 commands; fresh clone to healthy in **1 min 57 s** (build without cache 101 s); base images already present | Yes |
| QAS-11 Testability | â‰¥ 80 % coverage of services and data; suite â‰¤ 3 min | **97.5 %** services + data (total 96.3 %); 174 passed, 3 skipped (PostgreSQL) in 21 s locally; CI tests job 63 s | Yes |
| QAS-12 Recoverability | back in â‰¤ 30 s; 0 committed changes lost | uvicorn killed with SIGKILL while saving: HTTP back in **1.9 s**, Docker "healthy" in 6.0 s; 16/16 entries confirmed before the crash present, 0 lost | Yes |

(*) Loading the new key ring needs `docker compose up -d --force-recreate app`, which made the app unavailable for about 4.4 s (9.7 s until "healthy"). The rotation itself causes no downtime.

## Notes for the report

- **QAS-8:** Locust was replaced by one small Python client per container, so that the 20 users have 20 IPs as in reality; from a single host they would share the per-IP login rate limit (30 requests/min).
- **QAS-2:** the real password (guess #600) arrived while the IP was rate-limited, so it was never even evaluated. Attempts during the lock are refused before hashing.
- **QAS-12:** `docker kill` is treated by Docker as a manual stop, so the restart policy does not apply; the crash was simulated by killing the process from the Docker VM (as a segfault or OOM kill would do). With that, `restart: unless-stopped` restarted the container automatically.

## OWASP ZAP baseline (`zap/`)

| Run | High | Medium | Low | Informational |
|-----|------|--------|-----|---------------|
| Unauthenticated (`https://app:8443`) | 0 | 0 | 1 | 6 |
| Authenticated (session cookie, from `/vault`) | 0 | 1 | 6 | 6 |

- **Low, unauthenticated:** Cross-Origin-Embedder-Policy header missing. Accepted: the pages load no cross-origin resources.
- **Medium "CSP header not set" and Low "HSTS / Permissions-Policy not set", "Application Error Disclosure":** all on the same two responses, `GET /generator?...` answering **500**. The spider had followed `/logout` while other requests of the same session were in flight: the session row was deleted and the update of `last_seen_at` raised `StaleDataError`. The error response bypasses the security headers. **To fix:** treat a vanished session as "no session" (redirect to /login) instead of a 500.
- **Private IP disclosure** (`/account`, `/log`): the pages show the client IP of the user's own sessions and events, which is a feature; the IPs are Docker-internal in the test.
- **Timestamp disclosure, cache-control, suspicious comments in app.js, COEP:** informational or accepted.
