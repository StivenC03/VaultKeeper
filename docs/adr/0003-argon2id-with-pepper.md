# ADR-0003: Argon2id with pepper and rehash on login

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-1, QAS-8

## Context

Master-password hashes must resist offline guessing if the database is stolen, while logins stay fast enough (95th percentile ≤ 1.5 s with 20 concurrent logins).

## Decision

Passwords are stored as Argon2id(HMAC_pepper(password)) with m = 64 MiB, t = 3, p = 4 (RFC 9106). The pepper is a Docker secret. Hashing runs in a bounded pool of four workers, after the rate limit. When parameters change, the hash is upgraded transparently at the next successful login (`needs_rehash`).

## Rejected alternatives

- *bcrypt*, *PBKDF2*: not memory-hard, cheaper to attack with GPUs.

## Consequences

A dump without the pepper cannot even be attacked offline. Hashing is deliberately expensive, which is why the rate limit runs before it.
