#!/usr/bin/env bash
# Adds a new key-encryption key (KEK) version to ./secrets/kek_ring (QAS-7).
# Full rotation procedure, e.g. after a suspected exposure of the current KEK:
#   bash scripts/add_kek_version.sh                  # 1. new KEK version in the ring
#   docker compose up -d --force-recreate app        # 2. the app loads the new ring
#   docker compose exec app vaultkeeper rotate-kek   # 3. re-wrap every data key
#   docker compose exec app vaultkeeper kek-status   # 4. check: 0 keys on old versions
# The old version can then be removed from the ring (and the app recreated again).
set -euo pipefail
cd "$(dirname "$0")/.."
RING=secrets/kek_ring
[[ -s "$RING" ]] || { echo "No $RING: run scripts/init_secrets.sh first." >&2; exit 1; }

last=$(grep -E '^[0-9]+:' "$RING" | cut -d: -f1 | sort -n | tail -1)
next=$((last + 1))
echo "${next}:$(openssl rand -base64 32 | tr -d '\r\n')" >> "$RING"
echo "Added KEK version $next to $RING (versions now: $(cut -d: -f1 "$RING" | tr '\n' ' '))."
echo "Next: docker compose up -d --force-recreate app && docker compose exec app vaultkeeper rotate-kek"
