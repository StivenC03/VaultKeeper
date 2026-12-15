"""Alembic environment: runs the migrations with the database *owner* role.

In Docker Compose this runs in the one-shot ``migrate`` service, which is the
only one that receives the owner password; the web application connects with
the least-privilege ``vaultkeeper_app`` role (AD, Section 8.5).
"""

import os

from alembic import context
from sqlalchemy import create_engine, pool

from vaultkeeper.core.config import database_url_from_env
from vaultkeeper.models import metadata

config = context.config
target_metadata = metadata


def _url() -> str:
    return os.environ.get("VK_DATABASE_URL") or database_url_from_env()


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_url(), poolclass=pool.NullPool)
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
