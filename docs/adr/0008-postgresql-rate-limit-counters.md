# ADR-0008: Rate-limit counters in PostgreSQL instead of Redis

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-2, QAS-10

## Context

The rate limit needs shared counters with a time window. Redis is the usual choice, but it adds a third long-running container.

## Decision

Fixed-window counters are kept in the `rate_limit_counters` table and updated with an atomic upsert in a short transaction of their own, so a refused request is still counted. Old windows of a key are deleted on the next hit.

## Rejected alternatives

- *Redis*: an extra container to deploy, secure and back up.
- *In-process memory*: lost on restart and not shared between workers.

## Consequences

The deployment stays at two containers; PostgreSQL easily handles the expected load.
