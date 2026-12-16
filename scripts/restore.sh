#!/usr/bin/env bash
# Restores an encrypted backup created by scripts/backup.sh.
#   bash scripts/restore.sh backups/vaultkeeper-<date>.vkbak
# WARNING: it replaces the current content of the database.
set -euo pipefail
cd "$(dirname "$0")/.."
file=${1:?usage: bash scripts/restore.sh <backup file>}
[[ -s "$file" ]] || { echo "No such backup: $file" >&2; exit 1; }

read -r -p "This replaces ALL current data with $file. Type 'restore' to continue: " answer
[[ "$answer" == "restore" ]] || { echo "Cancelled."; exit 1; }

docker compose exec -T app vaultkeeper decrypt-backup < "$file" \
  | docker compose exec -T db pg_restore -U vaultkeeper_owner -d vaultkeeper \
      --clean --if-exists --no-owner --role=vaultkeeper_owner --single-transaction
echo "Restore completed. Check the audit log: docker compose exec app vaultkeeper verify-log"
