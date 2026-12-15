"""Tests that need a real PostgreSQL (run in CI with a postgres service container).

Set VK_TEST_DATABASE_URL to an empty database owned by the connecting role, e.g.
postgresql+psycopg://vaultkeeper:vaultkeeper@localhost:5432/vaultkeeper_test
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from sqlalchemy import create_engine, inspect

pytestmark = pytest.mark.postgres

URL = os.environ.get("VK_TEST_DATABASE_URL")


@pytest.fixture(scope="module")
def migrated_url() -> str:
    if not URL:
        pytest.skip("VK_TEST_DATABASE_URL is not set")
    env = {**os.environ, "VK_DATABASE_URL": URL}
    for args in (["downgrade", "base"], ["upgrade", "head"]):
        subprocess.run(  # noqa: S603 - fixed arguments
            [sys.executable, "-m", "alembic", *args], check=True, env=env
        )
    return URL


def test_migrations_create_the_schema(migrated_url: str):
    tables = set(inspect(create_engine(migrated_url)).get_table_names())
    assert {"rate_limit_counters", "alembic_version"} <= tables


def test_migrations_match_the_models(migrated_url: str):
    """The ORM models and the migrations describe the same schema."""
    env = {**os.environ, "VK_DATABASE_URL": migrated_url}
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "check"], env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
