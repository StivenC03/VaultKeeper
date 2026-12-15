# ADR-0006: In-process synchronous event bus; HMAC hash-chained audit log

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-2, QAS-5

## Context

A failed login must update counters, possibly lock the account, write an audit record and notify the user, without coupling the authentication service to all these reactions. Audit records must not be lost and tampering must be detectable.

## Decision

Security events are published on an in-process, synchronous publish-subscribe bus (Observer). Dispatch happens inside the request transaction, so an action and its audit record are committed together. Events published by subscribers are queued and dispatched after the current one. AuditLogger stores mac_i = HMAC_k(mac_{i-1} ‖ record_i); the database role of the application can only INSERT and SELECT on the audit table.

## Rejected alternatives

- *Message broker*: an extra container and asynchronous failure modes, no benefit at this scale.
- *Plain log table*: silent alteration would go unnoticed.

## Consequences

No lost or silently altered audit records. The control flow is less visible in the code, so events and subscribers are listed in the documentation.
