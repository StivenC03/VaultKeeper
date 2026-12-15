"""Imports every module that declares tables, so that ``Base.metadata`` is complete.

Used by Alembic (migrations/env.py) and by the tests that create the schema.
"""

from vaultkeeper.core.db import Base
from vaultkeeper.core.security import ratelimit  # noqa: F401  (rate_limit_counters)

metadata = Base.metadata
