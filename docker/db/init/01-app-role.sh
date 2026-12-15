#!/bin/sh
# Runs once, when the database volume is created (official postgres image).
# Creates the least-privilege role used by the web application: it can read and
# write the application tables, but not create or drop them; the migration of the
# audit log further revokes UPDATE and DELETE on it (append-only, AD Table 7).
set -eu

# Strip whitespace exactly as the application does when it reads the file.
APP_PASSWORD="$(tr -d ' \r\n\t' < /run/secrets/db_app_password)"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v app_password="$APP_PASSWORD" -v dbname="$POSTGRES_DB" -v owner="$POSTGRES_USER" <<'EOSQL'
CREATE ROLE vaultkeeper_app LOGIN PASSWORD :'app_password';
GRANT CONNECT ON DATABASE :"dbname" TO vaultkeeper_app;
GRANT USAGE ON SCHEMA public TO vaultkeeper_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vaultkeeper_app;
ALTER DEFAULT PRIVILEGES FOR ROLE :"owner" IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO vaultkeeper_app;
EOSQL
