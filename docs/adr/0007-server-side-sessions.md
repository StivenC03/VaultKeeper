# ADR-0007: Server-side sessions instead of JWT

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-4

## Context

Users must be able to revoke sessions (and lockout or password change must end them) immediately.

## Decision

Sessions are rows in PostgreSQL; the cookie holds a random token, and only its SHA-256 hash is stored. The cookie is HttpOnly, Secure, SameSite=Strict. The token is rotated after the second factor to prevent session fixation. Idle timeout 15 minutes, absolute lifetime 12 hours.

## Rejected alternatives

- *JWT*: cannot be revoked before expiry without a deny-list, which is a server-side session store anyway.

## Consequences

Immediate revocation and a simple model; one database lookup per request, negligible here.
