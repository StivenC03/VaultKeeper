"""Glue between the security chains and FastAPI.

Every router is created with :func:`secured_router`, which adds the chain of its
route group as a router-level dependency: there is no way to reach a route
without crossing its chain (a test checks this for every route of the app).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import APIRouter, Depends, Request
from starlette.concurrency import run_in_threadpool

from vaultkeeper.core.security.context import Decision, RequestContext
from vaultkeeper.core.security.handlers import SAFE_METHODS, SecurityHandler

#: Attribute set on the dependency so that tests can recognise secured routes.
SECURITY_GROUP_ATTR = "__security_group__"

PUBLIC = "public"
LOGIN = "login"
SECOND_FACTOR = "second_factor"
PROTECTED = "protected"
STEP_UP = "step_up"


class SecurityStop(Exception):
    """Raised when a chain stops a request; turned into an HTTP response by the app."""

    def __init__(self, decision: Decision):
        super().__init__(decision.reason)
        self.decision = decision


def security_chain(group: str) -> Callable[[Request], Awaitable[RequestContext]]:
    async def run_chain(request: Request) -> RequestContext:
        form = None
        if request.method not in SAFE_METHODS:
            # Starlette caches the parsed form, so the route can read it again.
            form = await request.form()
        ctx = RequestContext(request=request, group=group, form=form)
        chains: dict[str, SecurityHandler] = request.app.state.security_chains
        # Handlers may hit the database (blocking I/O): run them off the event loop.
        decision = await run_in_threadpool(chains[group].handle, ctx)
        if not decision.is_continue:
            raise SecurityStop(decision)
        request.state.security = ctx
        return ctx

    setattr(run_chain, SECURITY_GROUP_ATTR, group)
    return run_chain


def secured_router(group: str, **kwargs: Any) -> APIRouter:
    """An APIRouter whose every route runs the security chain of ``group`` first."""
    dependencies = [Depends(security_chain(group)), *kwargs.pop("dependencies", [])]
    return APIRouter(dependencies=dependencies, **kwargs)


def get_security_context(request: Request) -> RequestContext:
    """Route dependency: the context enriched by the chain (session, principal...)."""
    ctx: RequestContext | None = getattr(request.state, "security", None)
    if ctx is None:  # pragma: no cover - would mean a route outside every chain
        raise RuntimeError("route is not protected by a security chain")
    return ctx
