"""Operator command-line interface (AD, Section 8.5; FR-12).

The operator administers VaultKeeper only from a terminal inside the
application container, never from the web:

    docker compose exec app vaultkeeper <command>

Like ``vaultkeeper.app``, this module is a composition root: it may use every
feature to build what a command needs.
"""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import BinaryIO, TextIO

from vaultkeeper import __version__
from vaultkeeper.core.config import Settings
from vaultkeeper.core.db import SessionFactory, make_engine, make_session_factory


@dataclass
class Streams:
    """Standard streams, replaceable in the tests."""

    stdin: BinaryIO
    stdout: BinaryIO
    out: TextIO
    err: TextIO

    @classmethod
    def system(cls) -> Streams:
        return cls(sys.stdin.buffer, sys.stdout.buffer, sys.stdout, sys.stderr)


Command = Callable[[Settings, Streams], int]


def _with_database(settings: Settings, work: Callable[[SessionFactory], int]) -> int:
    engine = make_engine(settings.database_url)
    try:
        return work(make_session_factory(engine))
    finally:
        engine.dispose()


# ------------------------------------------------------------------ audit log
def _verify_log(settings: Settings, io: Streams) -> int:
    """Verify the integrity of the hash-chained audit log."""
    from vaultkeeper.audit.services import AuditService

    def work(factory: SessionFactory) -> int:
        with factory() as db:
            return_value = AuditService(db, settings.secrets.audit_mac_key).verify_chain()
        if return_value.ok:
            print(f"OK: audit log intact ({return_value.records} records verified).", file=io.out)
            return 0
        print(
            f"ALERT: audit log altered at record #{return_value.first_broken_index} "
            f"(id {return_value.first_broken_id}): this record or the previous one was "
            "modified, inserted or deleted.",
            file=io.err,
        )
        return 2

    return _with_database(settings, work)


# ------------------------------------------------------------------ key management
def _print_versions(counts: dict[int, int], ring: dict[int, bytes], io: Streams) -> None:
    current = max(ring)
    for version in sorted(set(counts) | set(ring)):
        marks = []
        if version == current:
            marks.append("current")
        if version not in ring:
            marks.append("MISSING from the key ring")
        suffix = f" ({', '.join(marks)})" if marks else ""
        print(f"  KEK v{version}: {counts.get(version, 0)} data keys{suffix}", file=io.out)


def _kek_status(settings: Settings, io: Streams) -> int:
    """Show how many data keys each key-encryption key wraps."""
    from vaultkeeper.auth.data.repositories import SqlWrappedKeyStore

    ring = settings.secrets.kek_ring

    def work(factory: SessionFactory) -> int:
        with factory() as db:
            counts = SqlWrappedKeyStore(db).version_counts()
        print(f"Key ring versions: {sorted(ring)}", file=io.out)
        _print_versions(counts, ring, io)
        old = [v for v in counts if v != max(ring)]
        if old:
            print("Run 'vaultkeeper rotate-kek' to re-wrap them with the current KEK.", file=io.out)
        return 0

    return _with_database(settings, work)


def _rotate_kek(settings: Settings, io: Streams) -> int:
    """Re-wrap every data key with the newest KEK (QAS-7: no entry is re-encrypted)."""
    from vaultkeeper.app import audit_subscribers
    from vaultkeeper.auth.data.repositories import SqlWrappedKeyStore
    from vaultkeeper.core.crypto.envelope import KeyManager
    from vaultkeeper.core.events.events import KeyRotated
    from vaultkeeper.core.events.wiring import build_bus

    ring = settings.secrets.kek_ring

    def work(factory: SessionFactory) -> int:
        start = time.perf_counter()
        with factory() as db:
            store = SqlWrappedKeyStore(db)
            manager = KeyManager(ring, store)
            rewrapped = manager.rotate_kek()
            bus = build_bus(db, [audit_subscribers(settings.secrets.audit_mac_key)])
            bus.publish(
                KeyRotated(
                    user_id=None,
                    new_version=manager.current_version,
                    rewrapped_keys=rewrapped,
                    ip="operator-cli",
                )
            )
            db.commit()  # all data keys and the audit record, in one transaction
            counts = store.version_counts()
        elapsed = time.perf_counter() - start
        print(
            f"Re-wrapped {rewrapped} data keys with KEK v{manager.current_version} "
            f"in {elapsed:.2f} s; no vault entry was re-encrypted.",
            file=io.out,
        )
        _print_versions(counts, ring, io)
        return 0

    return _with_database(settings, work)


# ------------------------------------------------------------------ backups
def _backup_key(settings: Settings, io: Streams) -> bytes | None:
    key = settings.secrets.backup_key
    if key is None:
        print(
            "ERROR: the backup_key secret is missing. Run scripts/init_secrets.sh (it keeps "
            "the existing secrets) and recreate the app container.",
            file=io.err,
        )
    return key


def _encrypt_backup(settings: Settings, io: Streams) -> int:
    """Encrypt a database dump read from stdin; write the backup to stdout."""
    from vaultkeeper.core.crypto.backup import BackupError, encrypt_backup

    key = _backup_key(settings, io)
    if key is None:
        return 1
    try:
        io.stdout.write(encrypt_backup(key, io.stdin.read()))
    except BackupError as exc:
        print(f"ERROR: {exc}", file=io.err)
        return 1
    io.stdout.flush()
    return 0


def _decrypt_backup(settings: Settings, io: Streams) -> int:
    """Decrypt a backup read from stdin; write the database dump to stdout."""
    from vaultkeeper.core.crypto.backup import BackupError, decrypt_backup

    key = _backup_key(settings, io)
    if key is None:
        return 1
    try:
        io.stdout.write(decrypt_backup(key, io.stdin.read()))
    except BackupError as exc:
        print(f"ERROR: {exc}", file=io.err)
        return 2
    io.stdout.flush()
    return 0


COMMANDS: dict[str, tuple[str, Command]] = {
    "verify-log": ("verify the integrity of the hash-chained audit log", _verify_log),
    "kek-status": ("show how many data keys each KEK version wraps", _kek_status),
    "rotate-kek": ("re-wrap every data key with the newest KEK", _rotate_kek),
    "encrypt-backup": ("encrypt a database dump (stdin -> stdout)", _encrypt_backup),
    "decrypt-backup": ("decrypt a backup (stdin -> stdout)", _decrypt_backup),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultkeeper", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"VaultKeeper {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    for name, (help_text, _) in COMMANDS.items():
        sub.add_parser(name, help=help_text)
    return parser


def main(
    argv: Sequence[str] | None = None,
    settings: Settings | None = None,
    streams: Streams | None = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    _, command = COMMANDS[args.command]
    return command(settings or Settings.from_env(), streams or Streams.system())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
