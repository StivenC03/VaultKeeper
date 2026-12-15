"""Imports every module that declares tables, so that ``Base.metadata`` is complete.

Used by Alembic (migrations/env.py) and by the tests that create the schema.
"""

from vaultkeeper.audit.data import models as audit_models  # noqa: F401  (audit_records, ...)
from vaultkeeper.auth.data import models as auth_models  # noqa: F401  (users, sessions, ...)
from vaultkeeper.core.db import Base
from vaultkeeper.core.security import ratelimit  # noqa: F401  (rate_limit_counters)
from vaultkeeper.vault.data import models as vault_models  # noqa: F401  (vault_entries)

metadata = Base.metadata
