# ADR-0004: Ordered security chain assembled per route group

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-2, QAS-3, QAS-4, QAS-6

## Context

Every protected request needs several checks (rate limit, session, CSRF, second factor, authorisation). Scattering them in route handlers duplicates code, and forgetting one in a single route opens a hole.

## Decision

A pipe-and-filter pipeline, implemented with Chain of Responsibility (+ Template Method in `SecurityHandler.handle`), runs as a router-level FastAPI dependency. `SecurityChainBuilder` builds one chain per route group from `CHAIN_CONFIG` in `vaultkeeper/app.py`, ordered from the cheapest to the most expensive check. A test verifies that every route of the application crosses a chain.

## Rejected alternatives

- *Checks inside each route handler*: easy to forget, hard to review.

## Consequences

A new check is a new handler class plus one configuration line. The order is explicit and tested.
