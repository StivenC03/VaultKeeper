"""Per-request event bus (Design Patterns document, Section 2.3).

The composition root registers *subscriber factories*; for each request a new
bus is created and the subscribers are bound to the request's database session,
so that their writes (audit record, lockout, notification) join the same
transaction as the action that published the event.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from vaultkeeper.core.db import get_db
from vaultkeeper.core.events.bus import SecurityEventBus

#: Called with (db session, bus); subscribes one or more subscribers on the bus.
SubscriberFactory = Callable[[Session, SecurityEventBus], None]


def build_bus(db: Session, factories: Sequence[SubscriberFactory]) -> SecurityEventBus:
    bus = SecurityEventBus()
    for factory in factories:
        factory(db, bus)
    return bus


def get_event_bus(request: Request, db: Session = Depends(get_db)) -> SecurityEventBus:
    """FastAPI dependency: the event bus of this request."""
    return build_bus(db, request.app.state.subscriber_factories)
