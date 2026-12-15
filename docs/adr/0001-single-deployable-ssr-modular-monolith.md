# ADR-0001: One deployable application, SSR, layered modular monolith

- **Status:** Accepted
- **Date:** 2026-11-22 (Architectural Design, v1.0)
- **Quality scenarios:** QAS-1, QAS-10, QAS-11

## Context

VaultKeeper is built by two developers in a few weeks and runs on a single Docker host. Keys and decrypted data must never reach the browser, and the system must be easy to install, test and evaluate.

## Decision

The browser is a thin client: pages are rendered on the server with Jinja2 (client-server with server-side rendering). The code is one FastAPI application, split into feature modules (auth, vault, generator, audit, account) with strict layers inside each (web → services → domain → data) and a shared core. The allowed dependencies are checked in CI by import-linter (`[tool.importlinter]` in `pyproject.toml`).

## Rejected alternatives

- *SPA + REST API with tokens*: tokens and logic in the browser, exposed to XSS; two code bases.
- *Microservices (auth, vault, audit)*: service-to-service authentication, distributed transactions for audit records, more containers: a poor fit for two developers and one node.

## Consequences

Small attack surface (no tokens in JavaScript, strict CSP), one code base, easy installation. The server is a single point of failure and a less dynamic UI is accepted for this scope.
