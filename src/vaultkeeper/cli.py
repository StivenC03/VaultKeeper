"""Operator command-line interface (AD, Section 8.5).

The operator administers VaultKeeper only from a terminal inside the
application container, never from the web:

    docker compose exec app vaultkeeper <command>

Commands are added by the features (log verification, key rotation, backups).
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from vaultkeeper import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultkeeper", description=__doc__.splitlines()[0])
    parser.add_argument("--version", action="version", version=f"VaultKeeper {__version__}")
    parser.add_subparsers(dest="command", metavar="<command>")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    return 0  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
