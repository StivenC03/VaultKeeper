#!/usr/bin/env bash
# Generates the secrets of VaultKeeper in ./secrets (git-ignored), mounted by
# Docker Compose as Docker secrets. Run it once before `docker compose up`.
#   bash scripts/init_secrets.sh          # keeps existing secrets
#   bash scripts/init_secrets.sh --force  # regenerates everything (data become unreadable!)
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: do not rewrite "/CN=..." as a path

cd "$(dirname "$0")/.."
DIR=secrets
FORCE=0
[[ "${1:-}" == "--force" ]] && FORCE=1

command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
mkdir -p "$DIR"
chmod 700 "$DIR"

write() {  # write <name> <command...>: create a secret unless it exists
  local name=$1; shift
  if [[ -s "$DIR/$name" && $FORCE -eq 0 ]]; then
    echo "  kept      $name"
  else
    # tr: OpenSSL on Windows ends lines with CRLF; secrets must be identical everywhere
    "$@" | tr -d '\r' > "$DIR/$name"
    echo "  generated $name"
  fi
}

key256() { openssl rand -base64 32; }
password() { openssl rand -hex 24; }
kek_ring() { echo "1:$(openssl rand -base64 32)"; }

echo "Generating secrets in ./$DIR"
write db_owner_password password
write db_app_password   password
write pepper            key256
write audit_mac_key     key256
write kek_ring          kek_ring
write backup_key        key256   # separate key for the encrypted backups

if [[ -s "$DIR/tls_cert" && -s "$DIR/tls_key" && $FORCE -eq 0 ]]; then
  echo "  kept      tls_cert, tls_key"
else
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
    -keyout "$DIR/tls_key" -out "$DIR/tls_cert" -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" 2>/dev/null
  echo "  generated tls_cert, tls_key (self-signed certificate for localhost)"
fi

# The directory is private to the owner; the files must be readable by the
# non-root user of the containers, because Compose bind-mounts them as they are.
chmod 644 "$DIR"/*
echo "Done. Never commit ./$DIR: it is listed in .gitignore."
