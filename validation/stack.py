"""Helpers to drive the throw-away validation stack (project "vkval", port 9443).

Run from the repository root with the project's virtualenv, e.g.:
    .venv\\Scripts\\python validation\\stack.py up      # secrets + build + start, waits until healthy
    .venv\\Scripts\\python validation\\stack.py down    # stop and delete its volume
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import platform
import secrets as pysecrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VALIDATION = ROOT / "validation"
SECRETS = VALIDATION / ".secrets"
RESULTS = VALIDATION / "results"
TMP = VALIDATION / ".tmp"
PROJECT = "vkval"
APP_CONTAINER = f"{PROJECT}-app-1"
DB_CONTAINER = f"{PROJECT}-db-1"
NETWORK = f"{PROJECT}_frontend"  # the app is reachable there as https://app:8443
HOST_URL = "https://localhost:9443"
INNER_URL = "https://app:8443"
CLIENT_IMAGE = "vaultkeeper-validation-client:latest"

COMPOSE = [
    "docker", "compose", "-p", PROJECT,
    "-f", str(ROOT / "compose.yaml"),
    "-f", str(VALIDATION / "compose.validation.yaml"),
]


def run(cmd: list[str], check: bool = True, capture: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=capture, text=True, **kw)


def compose(*args: str, check: bool = True, capture: bool = True, **kw) -> subprocess.CompletedProcess:
    return run([*COMPOSE, *args], check=check, capture=capture, **kw)


# ------------------------------------------------------------------ secrets
def _key256() -> str:
    return base64.b64encode(pysecrets.token_bytes(32)).decode()


def _self_signed() -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=825))
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("localhost"), x509.DNSName("app"),
             x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem_cert = cert.public_bytes(serialization.Encoding.PEM).decode()
    pem_key = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    return pem_cert, pem_key


def init_secrets() -> None:
    """Same formats as scripts/init_secrets.sh, written to validation/.secrets."""
    SECRETS.mkdir(parents=True, exist_ok=True)
    values = {
        "db_owner_password": pysecrets.token_hex(24),
        "db_app_password": pysecrets.token_hex(24),
        "pepper": _key256(),
        "audit_mac_key": _key256(),
        "kek_ring": f"1:{_key256()}",
        "backup_key": _key256(),
    }
    for name, value in values.items():
        path = SECRETS / name
        if not path.exists() or not path.read_text().strip():
            path.write_text(value + "\n", newline="\n")
    if not (SECRETS / "tls_cert").exists():
        cert, key = _self_signed()
        (SECRETS / "tls_cert").write_text(cert, newline="\n")
        (SECRETS / "tls_key").write_text(key, newline="\n")


def add_kek_version() -> int:
    """Equivalent of scripts/add_kek_version.sh for validation/.secrets/kek_ring."""
    ring = SECRETS / "kek_ring"
    lines = [line for line in ring.read_text().splitlines() if line.strip()]
    nxt = max(int(line.split(":", 1)[0]) for line in lines) + 1
    lines.append(f"{nxt}:{_key256()}")
    ring.write_text("\n".join(lines) + "\n", newline="\n")
    return nxt


# ------------------------------------------------------------------ lifecycle
def health_status(container: str = APP_CONTAINER) -> str:
    out = run(["docker", "inspect", "-f", "{{.State.Health.Status}}", container], check=False)
    return out.stdout.strip() if out.returncode == 0 else "missing"


def wait_healthy(timeout: float = 600, container: str = APP_CONTAINER) -> float:
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if health_status(container) == "healthy":
            return time.monotonic() - start
        time.sleep(0.5)
    raise TimeoutError(f"{container} not healthy after {timeout} s")


def up(build: bool = True) -> None:
    init_secrets()
    args = ["up", "-d"] + (["--build"] if build else [])
    compose(*args, capture=False)
    wait_healthy()


def down() -> None:
    compose("down", "-v", capture=False)


def build_client_image() -> None:
    run(["docker", "build", "-q", "-t", CLIENT_IMAGE, str(VALIDATION / "client")], capture=False)


def run_client(name: str, *args: str, detach: bool = True) -> subprocess.CompletedProcess:
    """Runs validation/<script> in a client container on the frontend network (own IP)."""
    cmd = [
        "docker", "run", "--rm", "--name", name, "--network", NETWORK,
        "-v", f"{VALIDATION}:/work", "-w", "/work",
    ]
    if detach:
        cmd.append("-d")
    return run([*cmd, CLIENT_IMAGE, "python", *args])


# ------------------------------------------------------------------ reporting
def environment() -> dict:
    def cmd(c: list[str]) -> str:
        r = run(c, check=False)
        return r.stdout.strip()

    cpu = cmd(["powershell", "-NoProfile", "-Command",
               "(Get-CimInstance Win32_Processor).Name"]) if sys.platform == "win32" else platform.processor()
    return {
        "date": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "os": platform.platform(),
        "cpu": cpu,
        "logical_cpus_host": __import__("os").cpu_count(),
        "docker_server": cmd(["docker", "version", "--format", "{{.Server.Version}}"]),
        "docker_vm": cmd(["docker", "info", "--format", "{{.NCPU}} CPU, {{.MemTotal}} bytes RAM"]),
        "compose": cmd(["docker", "compose", "version", "--short"]),
        "git_commit": cmd(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"]),
    }


def save(name: str, data: dict) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / name
    data = {"environment": environment(), **data}
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"saved {path.relative_to(ROOT)}")
    return path


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile."""
    if not values:
        return float("nan")
    ordered = sorted(values)
    rank = max(1, int(-(-p / 100 * len(ordered) // 1)))
    return ordered[min(rank, len(ordered)) - 1]


if __name__ == "__main__":
    action = sys.argv[1] if len(sys.argv) > 1 else "up"
    {"up": up, "down": down, "secrets": init_secrets, "client": build_client_image}[action]()
