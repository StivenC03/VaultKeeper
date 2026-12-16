"""Application settings and secrets.

Settings come from environment variables; secrets (keys, pepper, database
passwords) come from files, normally the Docker secrets mounted in
``/run/secrets`` (ADR-02: keys are kept apart from the data they protect).
Nothing secret is ever read from an environment variable or the repository.
"""

from __future__ import annotations

import base64
import binascii
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote


class ConfigurationError(RuntimeError):
    """Raised when a required setting or secret is missing or malformed."""


def _decode_key(text: str, name: str) -> bytes:
    try:
        key = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigurationError(f"secret {name!r} is not valid base64") from exc
    if len(key) != 32:
        raise ConfigurationError(f"secret {name!r} must be 32 bytes (256 bits)")
    return key


def parse_kek_ring(text: str) -> dict[int, bytes]:
    """Parse the key-encryption-key ring: one ``version:base64key`` per line."""
    ring: dict[int, bytes] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        version, _, encoded = line.partition(":")
        if not version.isdigit() or not encoded:
            raise ConfigurationError("kek_ring lines must look like '<version>:<base64 key>'")
        ring[int(version)] = _decode_key(encoded, f"kek_ring v{version}")
    if not ring:
        raise ConfigurationError("kek_ring contains no key")
    return ring


@dataclass(frozen=True, repr=False)
class Secrets:
    """Key material of the application. ``repr`` is disabled to avoid leaking it in logs."""

    kek_ring: dict[int, bytes]
    audit_mac_key: bytes
    pepper: bytes
    #: Separate key for the encrypted database backups (optional: only the
    #: operator commands need it, the web application never reads it).
    backup_key: bytes | None = None

    @classmethod
    def from_directory(cls, directory: Path) -> Secrets:
        def read(name: str) -> str:
            path = directory / name
            try:
                return path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ConfigurationError(f"cannot read secret {name!r} in {directory}") from exc

        backup_file = directory / "backup_key"
        return cls(
            kek_ring=parse_kek_ring(read("kek_ring")),
            audit_mac_key=_decode_key(read("audit_mac_key"), "audit_mac_key"),
            pepper=_decode_key(read("pepper"), "pepper"),
            backup_key=(
                _decode_key(read("backup_key"), "backup_key") if backup_file.exists() else None
            ),
        )

    @classmethod
    def generate(cls) -> Secrets:
        """Fresh random secrets, used only by the tests."""
        return cls(
            kek_ring={1: os.urandom(32)},
            audit_mac_key=os.urandom(32),
            pepper=os.urandom(32),
            backup_key=os.urandom(32),
        )

    def __repr__(self) -> str:
        return f"Secrets(kek_versions={sorted(self.kek_ring)})"


@dataclass(frozen=True)
class Settings:
    database_url: str
    secrets: Secrets = field(repr=False)
    environment: str = "production"
    #: Idle and absolute session lifetimes (AD, Section 4.4: 15-minute idle timeout).
    session_idle_minutes: int = 15
    session_absolute_hours: int = 12
    #: Cookies are always Secure: the application is served only over HTTPS.
    cookie_secure: bool = True
    #: Size of the bounded pool for Argon2id hashing (AD, Section 4.4).
    hashing_workers: int = 4

    @property
    def is_testing(self) -> bool:
        return self.environment == "test"

    @classmethod
    def from_env(cls) -> Settings:
        env = os.environ
        secrets_dir = Path(env.get("VK_SECRETS_DIR", "/run/secrets"))
        return cls(
            database_url=env.get("VK_DATABASE_URL") or database_url_from_env(env, secrets_dir),
            secrets=Secrets.from_directory(secrets_dir),
            environment=env.get("VK_ENV", "production"),
        )


def database_url_from_env(
    env: os._Environ[str] | dict[str, str] | None = None, secrets_dir: Path | None = None
) -> str:
    """Build the PostgreSQL URL; the password is read from a secret file."""
    env = os.environ if env is None else env
    secrets_dir = secrets_dir or Path(env.get("VK_SECRETS_DIR", "/run/secrets"))
    password_file = Path(env.get("DB_PASSWORD_FILE", secrets_dir / "db_app_password"))
    try:
        password = password_file.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigurationError(f"cannot read database password file {password_file}") from exc
    user = env.get("DB_USER", "vaultkeeper_app")
    host = env.get("DB_HOST", "db")
    port = env.get("DB_PORT", "5432")
    name = env.get("DB_NAME", "vaultkeeper")
    return f"postgresql+psycopg://{quote(user)}:{quote(password)}@{host}:{port}/{name}"
