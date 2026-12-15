# Architecture Decision Records

Lightweight ADRs (Nygard format). ADR-0001 to ADR-0006 summarise Table 8 of the
Architectural Design document; ADR-0007 and ADR-0008 record minor decisions.

| ADR | Decision |
|-----|----------|
| [0001](0001-single-deployable-ssr-modular-monolith.md) | One deployable application: SSR, layered modular monolith |
| [0002](0002-server-side-envelope-encryption.md) | Server-side envelope encryption; master key as a Docker secret |
| [0003](0003-argon2id-with-pepper.md) | Argon2id with pepper and rehash on login |
| [0004](0004-ordered-security-chain.md) | Ordered security chain assembled per route group |
| [0005](0005-ownership-proxy.md) | Ownership enforced by a Proxy; denial returns 404 |
| [0006](0006-in-process-event-bus-hmac-audit-log.md) | In-process synchronous event bus; HMAC hash-chained audit log |
| [0007](0007-server-side-sessions.md) | Server-side sessions instead of JWT |
| [0008](0008-postgresql-rate-limit-counters.md) | Rate-limit counters in PostgreSQL instead of Redis |
