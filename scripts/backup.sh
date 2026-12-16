#!/usr/bin/env bash
# Creates an encrypted backup of the database in ./backups (git-ignored).
# The dump is produced by pg_dump in the db container and encrypted with
# AES-256-GCM by the app container, using the separate backup_key secret:
# the plaintext dump is never written to disk.
# Schedule it daily, e.g. with cron:  0 3 * * * cd /path/to/VaultKeeper && bash scripts/backup.sh
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p backups
file="backups/vaultkeeper-$(date -u +%Y%m%dT%H%M%SZ).vkbak"

docker compose exec -T db pg_dump -U vaultkeeper_owner -d vaultkeeper --format=custom \
  | docker compose exec -T app vaultkeeper encrypt-backup > "$file.part"
mv "$file.part" "$file"
echo "Encrypted backup written to $file ($(wc -c < "$file") bytes)."
