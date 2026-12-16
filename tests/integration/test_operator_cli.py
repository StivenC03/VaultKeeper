"""Tests of the operator command-line interface (FR-12): KEK rotation and backups."""

from __future__ import annotations

import io
import os
from dataclasses import replace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select

from tests.conftest import FakeClock
from tests.helpers import login, post, second_factor, sign_up
from vaultkeeper.app import create_app
from vaultkeeper.audit.data.models import AuditRecordRow
from vaultkeeper.cli import Streams, main
from vaultkeeper.core.config import Secrets, Settings
from vaultkeeper.core.crypto.backup import BackupError, decrypt_backup, encrypt_backup
from vaultkeeper.core.crypto.hashing import FastTestHasher
from vaultkeeper.core.crypto.totp import PyOtpVerifier
from vaultkeeper.models import metadata


def streams(stdin: bytes = b"") -> Streams:
    return Streams(io.BytesIO(stdin), io.BytesIO(), io.StringIO(), io.StringIO())


def make_app(settings: Settings, clock: FakeClock) -> FastAPI:
    app = create_app(settings)
    metadata.create_all(app.state.engine)
    app.state.password_hasher = FastTestHasher()
    app.state.totp_verifier = PyOtpVerifier(clock=clock)
    return app


@pytest.fixture
def file_settings(tmp_path, settings: Settings) -> Settings:
    return replace(settings, database_url=f"sqlite:///{tmp_path / 'vk.db'}")


# ------------------------------------------------------------------ KEK rotation (QAS-7)
def test_kek_rotation_keeps_every_vault_and_totp_readable(
    file_settings: Settings, totp_clock: FakeClock
):
    old = file_settings.secrets
    app = make_app(file_settings, totp_clock)
    with TestClient(app, base_url="https://testserver") as client:
        seed, _ = sign_up(client, totp_clock)
        saved = post(client, "/vault/new", {"title": "Bank", "password": "before-rotation"})
        entry_url = saved.headers["location"]
    app.state.engine.dispose()

    # 1. a new KEK version is added to the ring, 2. rotate-kek re-wraps the data keys.
    ring = {**old.kek_ring, 2: os.urandom(32)}
    rotated = replace(file_settings, secrets=replace(old, kek_ring=ring))
    out = streams()
    assert main(["rotate-kek"], settings=rotated, streams=out) == 0
    report = out.out.getvalue()
    assert "Re-wrapped 1 data keys with KEK v2" in report and "KEK v1: 0 data keys" in report

    # 3. the old KEK can be retired: login (TOTP seed) and vault still work with v2 only.
    retired = replace(file_settings, secrets=replace(old, kek_ring={2: ring[2]}))
    app = make_app(retired, totp_clock)
    with TestClient(app, base_url="https://testserver") as client:
        assert login(client).status_code == 303
        totp_clock.advance()
        assert second_factor(client, seed, totp_clock).headers["location"] == "/vault"
        assert "before-rotation" in client.get(entry_url).text
        with app.state.session_factory() as db:
            events = db.scalars(select(AuditRecordRow.event)).all()
        assert "KeyRotated" in events
    app.state.engine.dispose()

    assert main(["verify-log"], settings=retired, streams=streams()) == 0
    status = streams()
    assert main(["kek-status"], settings=retired, streams=status) == 0
    assert "KEK v2: 1 data keys (current)" in status.out.getvalue()


def test_kek_status_flags_keys_on_old_versions(file_settings: Settings, totp_clock: FakeClock):
    app = make_app(file_settings, totp_clock)
    with TestClient(app, base_url="https://testserver") as client:
        sign_up(client, totp_clock)
    app.state.engine.dispose()
    ring = {**file_settings.secrets.kek_ring, 2: os.urandom(32)}
    newer = replace(file_settings, secrets=replace(file_settings.secrets, kek_ring=ring))
    out = streams()
    main(["kek-status"], settings=newer, streams=out)
    assert "KEK v1: 1 data keys" in out.out.getvalue() and "rotate-kek" in out.out.getvalue()


# ------------------------------------------------------------------ backups
def test_backup_roundtrip_through_the_cli(settings: Settings):
    dump = os.urandom(5000)
    encrypted = streams(dump)
    assert main(["encrypt-backup"], settings=settings, streams=encrypted) == 0
    backup = encrypted.stdout.getvalue()
    assert backup.startswith(b"VKBAK1") and dump not in backup
    decrypted = streams(backup)
    assert main(["decrypt-backup"], settings=settings, streams=decrypted) == 0
    assert decrypted.stdout.getvalue() == dump


def test_altered_or_foreign_backups_are_refused(settings: Settings):
    backup = encrypt_backup(settings.secrets.backup_key, b"pg_dump output")
    tampered = bytearray(backup)
    tampered[-1] ^= 1
    for data in (bytes(tampered), b"not a backup at all"):
        out = streams(data)
        assert main(["decrypt-backup"], settings=settings, streams=out) == 2
        assert "ERROR" in out.err.getvalue() and out.stdout.getvalue() == b""
    with pytest.raises(BackupError):
        decrypt_backup(os.urandom(32), backup)  # another installation's key


def test_backup_needs_its_own_key_and_a_non_empty_dump(settings: Settings):
    without_key = replace(settings, secrets=replace(settings.secrets, backup_key=None))
    out = streams(b"dump")
    assert main(["encrypt-backup"], settings=without_key, streams=out) == 1
    assert "backup_key secret is missing" in out.err.getvalue()
    assert main(["encrypt-backup"], settings=settings, streams=streams(b"")) == 1


def test_backup_key_file_is_optional(tmp_path):
    import base64

    for name in ("audit_mac_key", "pepper"):
        (tmp_path / name).write_text(base64.b64encode(os.urandom(32)).decode())
    (tmp_path / "kek_ring").write_text("1:" + base64.b64encode(os.urandom(32)).decode())
    assert Secrets.from_directory(tmp_path).backup_key is None
    (tmp_path / "backup_key").write_text(base64.b64encode(os.urandom(32)).decode())
    assert Secrets.from_directory(tmp_path).backup_key is not None


def test_help_lists_every_operator_command(capsys):
    assert main([]) == 0
    help_text = capsys.readouterr().out
    for command in ("verify-log", "kek-status", "rotate-kek", "encrypt-backup", "decrypt-backup"):
        assert command in help_text
