"""Encrypted database backups (AD, Section 8.5: dumps encrypted with a separate key).

Format: ``VKBAK1`` || 96-bit nonce || AES-256-GCM(ciphertext || tag). The magic
header is also the associated data, so a file from another format or version
cannot be decrypted by mistake. GCM detects any change to the file.
"""

from __future__ import annotations

from vaultkeeper.core.crypto.envelope import DecryptionError, open_sealed, seal

MAGIC = b"VKBAK1"


class BackupError(Exception):
    """Not a VaultKeeper backup, wrong key, or altered file."""


def encrypt_backup(key: bytes, dump: bytes) -> bytes:
    if not dump:
        raise BackupError("the database dump is empty: refusing to write an empty backup")
    return MAGIC + seal(key, dump, MAGIC)


def decrypt_backup(key: bytes, data: bytes) -> bytes:
    if not data.startswith(MAGIC):
        raise BackupError("this is not a VaultKeeper backup file")
    try:
        return open_sealed(key, data[len(MAGIC) :], MAGIC)
    except DecryptionError as exc:
        raise BackupError("wrong backup key, or the backup file was altered") from exc
