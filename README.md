# VaultKeeper

VaultKeeper is a web password manager developed for the *Software Architecture and Pattern Design* course (Politecnico di Bari, A.A. 2026/2027), Group 20, Cybersecurity macro-theme.

Users log in with a master password and a TOTP second factor, keep their credentials in an encrypted vault, generate strong passwords and consult the security events of their account.

**Team:** Stiven Cfarku (spokesperson), Gabriele Devita.

## Run it with Docker

Requirements: Docker Desktop (with Compose) and Git. On Windows, run the script from Git Bash or with `bash` in PowerShell.

```bash
git clone https://github.com/StivenC03/VaultKeeper.git
cd VaultKeeper
bash scripts/init_secrets.sh       # generates keys and passwords in ./secrets (git-ignored)
docker compose up --build -d       # starts db, applies migrations, starts app
```

Open <https://localhost:8443>. The certificate is self-signed for `localhost`, so the browser shows a warning the first time.

| Command | Purpose |
|---------|---------|
| `docker compose ps` | state of the containers (both should be *healthy*) |
| `docker compose logs -f app` | application logs |
| `docker compose exec app vaultkeeper --help` | operator command-line interface |
| `docker compose exec app vaultkeeper verify-log` | verify the integrity of the hash-chained audit log |
| `docker compose exec app vaultkeeper kek-status` | how many data keys each key-encryption key (KEK) version wraps |
| `bash scripts/backup.sh` | encrypted database backup in `./backups` (AES-256-GCM, separate `backup_key`) |
| `bash scripts/restore.sh backups/<file>.vkbak` | restore a backup (replaces the current data) |
| `docker compose down` | stop, keeping the data |
| `docker compose down -v` | stop and delete the database volume |

### First use

1. **Create account**: choose a username and a master password (at least 12 characters, not a common one). It cannot be recovered.
2. **Set up two-factor authentication**: scan the QR code with an authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, 2FAS...) and type the 6-digit code.
3. **Save the ten recovery codes**: they are shown only once. Each one replaces the authenticator a single time and then asks you to set up a new one.
4. From then on, logging in needs the master password **and** the code from the app.
5. **Security log** (menu): every login, failure, lockout and vault access of your account, with in-app notifications. After 10 different wrong passwords in 15 minutes the account is locked for 5, then 10, then at most 15 minutes.

### Operator tasks

The operator works only from a terminal; no administration page exists on the web.

**Rotate the master key (KEK)**, e.g. after a suspected exposure. Data keys are re-wrapped; no vault entry is re-encrypted.

```bash
bash scripts/add_kek_version.sh                  # adds version N+1 to secrets/kek_ring
docker compose up -d --force-recreate app        # the app loads the new key ring
docker compose exec app vaultkeeper rotate-kek   # re-wraps every data key with version N+1
docker compose exec app vaultkeeper kek-status   # 0 data keys must remain on old versions
```

The old version can then be deleted from `secrets/kek_ring` (and the app recreated).

**Backups.** `scripts/backup.sh` pipes `pg_dump` from the `db` container into the `app` container, which encrypts it with the `backup_key` secret: the plaintext dump never touches the disk. Schedule it daily (e.g. cron `0 3 * * *`) and keep `secrets/backup_key` in a safe place apart from the backups.

### Deployment

| Service | Image | Role |
|---------|-------|------|
| `db` | `postgres:17-alpine` | PostgreSQL, only on the internal `backend` network, data in the `pgdata` volume |
| `migrate` | `vaultkeeper-app` | one-shot job: `alembic upgrade head` with the owner role, then exits |
| `app` | `vaultkeeper-app` | FastAPI + Uvicorn over HTTPS on port 8443, non-root, read-only file system |

Secrets (`secrets/`, mounted in `/run/secrets`): `kek_ring` (key-encryption keys), `audit_mac_key`, `pepper`, `backup_key`, `db_owner_password`, `db_app_password`, `tls_cert`, `tls_key`. After pulling a version that adds a secret, run `bash scripts/init_secrets.sh` again: it keeps the existing ones and generates only the missing ones. The application connects with the least-privilege role `vaultkeeper_app`.

## Architecture

The design is described in the Architectural Design and Design Patterns documents; the main decisions are recorded in [`docs/adr`](docs/adr/README.md).

- **Styles:** client-server with server-side rendering; layered modular monolith; pipe-and-filter security pipeline; implicit invocation for security events.
- **Patterns:** Chain of Responsibility, Template Method and Builder (security chain); Proxy, Decorator and Factory Method (vault data access); Strategy and Adapter (generation, hashing, TOTP); Observer (security events).

```
src/vaultkeeper/
├── app.py            composition root: FastAPI app, security chains per route group, wiring
├── cli.py            operator command-line interface
├── core/             shared infrastructure (never imports a feature)
│   ├── security/     SecurityHandler + handlers, SecurityChainBuilder, CSRF, rate limit, headers
│   ├── events/       SecurityEventBus and security events
│   ├── crypto/       key derivation and cryptographic services
│   ├── db.py         engine, sessions, declarative base
│   └── web/          templates and public pages
├── auth/ vault/ generator/ audit/ account/   feature modules: web → services → domain → data
├── templates/        Jinja2 templates
└── static/           one stylesheet, one small script (strict CSP: nothing inline)
```

## Development

```powershell
py -3.12 -m venv .venv
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\pip install --no-deps -e .
.venv\Scripts\pytest                 # tests on in-memory SQLite
.venv\Scripts\ruff check .           # lint
.venv\Scripts\lint-imports           # architecture conformance (layers and features)
```

Tests marked `postgres` run against a real database when `VK_TEST_DATABASE_URL` is set (they always run in CI).

### Workflow

- `main` receives changes only through pull requests, reviewed by the other team member.
- One feature branch per issue (`feature/...`); CI (GitHub Actions) must be green: lint, import-linter, bandit, pip-audit, gitleaks, tests, Docker build and smoke test.
- Releases are tagged with semantic versions (`v0.1.0`, ...).
