"""In-process, synchronous publish-subscribe bus (Observer pattern, ADR-06).

The bus plays the role of the *subject*: publishers (services, repositories,
security handlers) only know the bus, subscribers only know the event types.
Dispatch is synchronous and happens inside the database transaction of the
request, so an action and its audit record are committed together or not at all.
"""

from __future__ import annotations

from collections import deque
from typing import Protocol, runtime_checkable

from vaultkeeper.core.events.events import SecurityEvent


@runtime_checkable
class SecuritySubscriber(Protocol):
    """Observer interface."""

    def on_event(self, event: SecurityEvent) -> None: ...


class SecurityEventBus:
    def __init__(self) -> None:
        self._subscriptions: list[tuple[type[SecurityEvent], SecuritySubscriber]] = []
        self._queue: deque[SecurityEvent] = deque()
        self._dispatching = False
        self._published: list[SecurityEvent] = []

    def subscribe(self, event_type: type[SecurityEvent], subscriber: SecuritySubscriber) -> None:
        """Register ``subscriber`` for ``event_type`` and all its subclasses."""
        if (event_type, subscriber) not in self._subscriptions:
            self._subscriptions.append((event_type, subscriber))

    def publish(self, event: SecurityEvent) -> None:
        """Notify every interested subscriber, in registration order.

        A subscriber may publish further events (e.g. LockoutPolicy publishes
        AccountLocked after a LoginFailed). They are queued and dispatched after
        the current event has reached all its subscribers, so every subscriber
        sees the events in the order in which they happened.
        """
        self._published.append(event)
        self._queue.append(event)
        if self._dispatching:
            return
        self._dispatching = True
        try:
            while self._queue:
                self._dispatch(self._queue.popleft())
        finally:
            self._dispatching = False
            self._queue.clear()

    def _dispatch(self, event: SecurityEvent) -> None:
        notified: list[SecuritySubscriber] = []
        for event_type, subscriber in self._subscriptions:
            if isinstance(event, event_type) and not any(s is subscriber for s in notified):
                notified.append(subscriber)
                subscriber.on_event(event)

    @property
    def published(self) -> tuple[SecurityEvent, ...]:
        """Events published so far on this bus (useful for tests and diagnostics)."""
        return tuple(self._published)
