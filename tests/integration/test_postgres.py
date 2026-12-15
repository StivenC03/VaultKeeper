"""Tests that need a real PostgreSQL (run in CI with a postgres service container).

Set VK_TEST_DATABASE_URL to an empty database owned by the connecting role, e.g.
postgresql+psycopg://vaultkeeper:vaultkeeper@localhost:5432/vaultkeeper_test
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ProgrammingError

pytestmark = pytest.mark.postgres

URL = os.environ.get("VK_TEST_DATABASE_URL")


APP_PASSWORD = "app-role-test-password"

#: Same set-up as docker/db/init/01-app-role.sh, for the database of the tests.
APP_ROLE_SETUP = f"""
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'vaultkeeper_app') THEN
        CREATE ROLE vaultkeeper_app LOGIN PASSWORD '{APP_PASSWORD}';
    END IF;
END
$$;
GRANT USAGE ON SCHEMA public TO vaultkeeper_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO vaultkeeper_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO vaultkeeper_app;
"""


@pytest.fixture(scope="module")
def migrated_url() -> str:
    if not URL:
        pytest.skip("VK_TEST_DATABASE_URL is not set")
    with create_engine(URL).begin() as conn:
        conn.execute(text(APP_ROLE_SETUP))
    env = {**os.environ, "VK_DATABASE_URL": URL}
    for args in (["downgrade", "base"], ["upgrade", "head"]):
        subprocess.run(  # noqa: S603 - fixed arguments
            [sys.executable, "-m", "alembic", *args], check=True, env=env
        )
    return URL


def test_migrations_create_the_schema(migrated_url: str):
    tables = set(inspect(create_engine(migrated_url)).get_table_names())
    assert {
        "rate_limit_counters",
        "users",
        "sessions",
        "recovery_codes",
        "audit_records",
        "failed_logins",
        "notifications",
    } <= tables


def test_migrations_match_the_models(migrated_url: str):
    """The ORM models and the migrations describe the same schema."""
    env = {**os.environ, "VK_DATABASE_URL": migrated_url}
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "check"], env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_app_role_can_append_to_the_audit_log_but_not_alter_it(migrated_url: str):
    """QAS-5 / ADR-0006: append-only audit log enforced by the database grants."""
    app_url = make_url(migrated_url).set(username="vaultkeeper_app", password=APP_PASSWORD)
    engine = create_engine(app_url)
    insert = text(
        "INSERT INTO audit_records (occurred_at, event, ip, user_agent, details, mac) "
        "VALUES (now(), 'Test', '', '', '{}', repeat('0', 64))"
    )
    with engine.begin() as conn:
        conn.execute(insert)
        assert conn.scalar(text("SELECT count(*) FROM audit_records")) >= 1
    for statement in ("UPDATE audit_records SET event = 'X'", "DELETE FROM audit_records"):
        with pytest.raises(ProgrammingError, match="permission denied"), engine.begin() as conn:
            conn.execute(text(statement))
    engine.dispose()
