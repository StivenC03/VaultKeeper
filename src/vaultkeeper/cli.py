"""Operator command-line interface (AD, Section 8.5).

The operator administers VaultKeeper only from a terminal inside the
application container, never from the web:

    docker compose exec app vaultkeeper <command>
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from vaultkeeper import __version__
from vaultkeeper.core.config import Settings
from vaultkeeper.core.db import make_engine, make_session_factory


def _verify_log(settings: Settings) -> int:
    """FR-12: verify the integrity of the hash-chained audit log."""
    from vaultkeeper.audit.services import AuditService

    engine = make_engine(settings.database_url)
    try:
        with make_session_factory(engine)() as db:
            result = AuditService(db, settings.secrets.audit_mac_key).verify_chain()
    finally:
        engine.dispose()
    if result.ok:
        print(f"OK: audit log intact ({result.records} records verified).")
        return 0
    print(
        f"ALERT: audit log altered at record #{result.first_broken_index} "
        f"(id {result.first_broken_id}): this record or the previous one was modified, "
        "inserted or deleted.",
        file=sys.stderr,
    )
    return 2


COMMANDS: dict[str, tuple[str, Callable[[Settings], int]]] = {
    "verify-log": ("verify the integrity of the hash-chained audit log", _verify_log),
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultkeeper", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"VaultKeeper {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    for name, (help_text, _) in COMMANDS.items():
        sub.add_parser(name, help=help_text)
    return parser


def main(argv: Sequence[str] | None = None, settings: Settings | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    _, command = COMMANDS[args.command]
    return command(settings or Settings.from_env())


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
