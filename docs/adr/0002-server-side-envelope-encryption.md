# ADR-0002: Server-side envelope encryption, master key as a Docker secret

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-1, QAS-7

## Context

A stolen database dump or backup must reveal no secret. Zero-knowledge (client-side) encryption would also protect against a compromised server, but it makes key derivation, recovery and 2FA much harder to build correctly in the time available.

## Decision

Every user-provided field of a vault entry and the TOTP seed are encrypted with AES-256-GCM under a per-user data key (DEK). DEKs are stored only wrapped by a key-encryption key (KEK) loaded from a Docker secret; several KEK versions can coexist in a key ring, so rotation re-wraps the DEKs without re-encrypting the entries. The associated data binds each ciphertext to user, entry, field and key version.

## Rejected alternatives

- *Zero-knowledge client*: strongest confidentiality, but out of scope for this release (natural evolution).
- *pgcrypto with keys in the database*: keys and data would be stolen together.

## Consequences

A database dump alone is useless to an attacker. VaultKeeper does not protect against full compromise of the host or a malicious operator; this limitation is documented.
