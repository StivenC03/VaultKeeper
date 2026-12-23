"""Seeds N users, each with its own data key wrapped by the current KEK (QAS-7).

Runs INSIDE the app container, with the application's own code and secrets:
    docker compose -p vkval ... exec -T app python - 1000 < validation/seed_users.py
The users get a real Argon2id hash (computed once) and a data key created by
KeyManager.dek_for, exactly as the first vault access of a real user does.
"""

import sys
import time

from vaultkeeper.auth.data.models import UserRow
from vaultkeeper.auth.data.repositories import SqlWrappedKeyStore
from vaultkeeper.core.config import Settings
from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.crypto.hashing import Argon2idHasher
from vaultkeeper.core.db import make_engine, make_session_factory

count = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
settings = Settings.from_env()
factory = make_session_factory(make_engine(settings.database_url))
password_hash = Argon2idHasher(settings.secrets.pepper).hash("seeded-user-not-for-login")
prefix = f"seed{int(time.time()) % 100000}"
start = time.perf_counter()
with factory() as db:
    keys = KeyManager(settings.secrets.kek_ring, SqlWrappedKeyStore(db))
    for i in range(count):
        user = UserRow(username=f"{prefix}-{i:04d}", password_hash=password_hash)
        db.add(user)
        db.flush()
        keys.dek_for(user.id)
        if i % 200 == 199:
            db.commit()
    db.commit()
print(f"seeded {count} users with data keys in {time.perf_counter() - start:.1f} s")
