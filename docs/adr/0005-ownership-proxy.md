# ADR-0005: Object ownership enforced by a Proxy; denial returns 404

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-3

## Context

Insecure direct object reference (IDOR) is the most common access-control flaw. Ownership must hold on every path that reads the vault, not only on the HTTP routes written today.

## Decision

All vault access goes through the repository stack Auditing(OwnershipProxy(Encrypting(Sql))), always built by a factory. The protection proxy checks the owner of the entry (metadata only, nothing is decrypted) and raises NotFound on mismatch, so a foreign entry is indistinguishable from a non-existing one.

## Rejected alternatives

- *Checks in every route*: forgotten on new paths (health report, export).

## Consequences

Ownership holds for every access path. As defence in depth, ciphertexts are bound to their owner, so a bypass would still fail to decrypt.
