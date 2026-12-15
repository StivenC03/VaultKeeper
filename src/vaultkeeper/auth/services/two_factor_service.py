"""Second factor use cases: TOTP enrolment, verification and recovery codes.

No path reaches the vault with a single factor (QAS-4): a recovery code
replaces the TOTP only once and forces a new enrolment, which itself requires
a valid code from the new authenticator.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy.orm import Session

from vaultkeeper.auth.data.models import UserRow
from vaultkeeper.auth.data.repositories import (
    RecoveryCodeRepository,
    SessionRepository,
    UserRepository,
    utc,
)
from vaultkeeper.auth.domain.policies import (
    PolicyViolation,
    RecoveryCodes,
    normalise_recovery_code,
)
from vaultkeeper.core.crypto.envelope import KeyManager
from vaultkeeper.core.crypto.keys import hmac_sha256
from vaultkeeper.core.crypto.totp import TotpVerifier
from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import (
    LoginFailed,
    RecoveryCodeUsed,
    TwoFactorEnrolled,
)

SEED_CONTEXT = "totp"
SEED_FIELD = "seed"


@dataclass(frozen=True)
class Enrolment:
    seed: str
    provisioning_uri: str


class TwoFactorService:
    def __init__(
        self,
        db: Session,
        verifier: TotpVerifier,
        keys: KeyManager,
        bus: SecurityEventBus,
        recovery_key: bytes,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._db = db
        self._users = UserRepository(db)
        self._codes = RecoveryCodeRepository(db)
        self._sessions = SessionRepository(db)
        self._verifier = verifier
        self._keys = keys
        self._bus = bus
        self._recovery_key = recovery_key
        self._clock = clock

    # ------------------------------------------------------------ helpers
    def _user(self, user_id: UUID) -> UserRow:
        user = self._users.get(user_id)
        if user is None:
            raise PolicyViolation("Unknown account.")
        return user

    def _seed(self, user: UserRow) -> str | None:
        if user.totp_seed_enc is None:
            return None
        return self._keys.dek_for(user.id).decrypt(user.totp_seed_enc, SEED_CONTEXT, SEED_FIELD)

    def _code_hash(self, code: str) -> str:
        return hmac_sha256(self._recovery_key, normalise_recovery_code(code).encode()).hex()

    def _accept(self, user: UserRow, code: str) -> bool:
        """Check a TOTP code and refuse replays of an already accepted time step."""
        seed = self._seed(user)
        if seed is None:
            return False
        step = self._verifier.matched_step(seed, code)
        if step is None or (user.totp_last_step is not None and step <= user.totp_last_step):
            return False
        user.totp_last_step = step
        return True

    def is_locked(self, user: UserRow) -> bool:
        until = utc(user.locked_until)
        return until is not None and until > self._clock()

    def _failed(self, user: UserRow, reason: str, ip: str, user_agent: str) -> None:
        self._bus.publish(
            LoginFailed(
                user_id=user.id, username=user.username, reason=reason, ip=ip, user_agent=user_agent
            )
        )

    def _check_may_enrol(self, user: UserRow, session_id: UUID) -> None:
        if user.totp_enrolled:
            raise PolicyViolation("Two-factor authentication is already active.")
        if user.recovery_pending:
            session = self._sessions.get(session_id)
            if session is None or not session.recovered:
                raise PolicyViolation(
                    "Enter one of your recovery codes before setting up a new authenticator."
                )

    # ------------------------------------------------------------ enrolment
    def start_enrolment(self, user_id: UUID, session_id: UUID) -> Enrolment:
        """Create (once) the pending seed shown as a QR code at the first login."""
        user = self._user(user_id)
        self._check_may_enrol(user, session_id)
        seed = self._seed(user)
        if seed is None:
            seed = self._verifier.new_seed()
            user.totp_seed_enc = self._keys.dek_for(user.id).encrypt(seed, SEED_CONTEXT, SEED_FIELD)
            user.totp_last_step = None
            self._db.commit()
        return Enrolment(seed, self._verifier.provisioning_uri(seed, user.username))

    def confirm_enrolment(
        self, user_id: UUID, session_id: UUID, code: str, *, ip: str, user_agent: str
    ) -> RecoveryCodes | None:
        """FR-02/FR-03: activate the TOTP and issue ten recovery codes (shown once)."""
        user = self._user(user_id)
        self._check_may_enrol(user, session_id)
        if not self._accept(user, code):
            self._failed(user, "wrong TOTP code at enrolment", ip, user_agent)
            self._db.commit()
            return None
        user.totp_enrolled = True
        user.recovery_pending = False
        codes = RecoveryCodes.generate()
        self._codes.replace_all(user.id, (self._code_hash(c) for c in codes.codes))
        self._bus.publish(TwoFactorEnrolled(user_id=user.id, ip=ip, user_agent=user_agent))
        self._db.commit()
        return codes

    # ------------------------------------------------------------ login
    def verify(self, user_id: UUID, code: str, *, ip: str, user_agent: str) -> bool:
        user = self._user(user_id)
        if self.is_locked(user):
            self._failed(user, "account locked", ip, user_agent)
            self._db.commit()
            return False
        ok = user.totp_enrolled and self._accept(user, code)
        if not ok:
            self._failed(user, "wrong TOTP code", ip, user_agent)
        self._db.commit()
        return ok

    def use_recovery_code(
        self, user_id: UUID, session_id: UUID, code: str, *, ip: str, user_agent: str
    ) -> bool:
        """FR-03: a recovery code replaces the TOTP once and forces re-enrolment."""
        user = self._user(user_id)
        if self.is_locked(user):
            self._failed(user, "account locked", ip, user_agent)
            self._db.commit()
            return False
        row = self._codes.find_unused(user.id, self._code_hash(code))
        # Allowed also while a previous recovery is pending (the user lost that session).
        if row is None or not (user.totp_enrolled or user.recovery_pending):
            self._failed(user, "wrong recovery code", ip, user_agent)
            self._db.commit()
            return False
        row.used_at = self._clock()
        user.totp_enrolled = False
        user.totp_seed_enc = None
        user.totp_last_step = None
        user.recovery_pending = True
        session = self._sessions.get(session_id)
        if session is not None:
            session.recovered = True
        self._db.flush()
        remaining = self._codes.count_unused(user.id)
        self._bus.publish(
            RecoveryCodeUsed(user_id=user.id, remaining=remaining, ip=ip, user_agent=user_agent)
        )
        self._db.commit()
        return True

    def account_locked(self, user_id: UUID) -> bool:
        return self.is_locked(self._user(user_id))

    def recovery_codes_left(self, user_id: UUID) -> int:
        return self._codes.count_unused(user_id)
