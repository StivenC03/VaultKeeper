"""Unit tests of the security event bus (Observer pattern)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from vaultkeeper.core.events.bus import SecurityEventBus
from vaultkeeper.core.events.events import (
    AccountLocked,
    EntryEvent,
    EntryViewed,
    LoginFailed,
    LoginSucceeded,
    SecurityEvent,
)


class Collector:
    def __init__(self) -> None:
        self.received: list[SecurityEvent] = []

    def on_event(self, event: SecurityEvent) -> None:
        self.received.append(event)


def failed(user=None) -> LoginFailed:
    return LoginFailed(user_id=user, username="alice", reason="password")


def test_subscribers_receive_only_the_types_they_registered_for():
    bus, logins, entries = SecurityEventBus(), Collector(), Collector()
    bus.subscribe(LoginFailed, logins)
    bus.subscribe(EntryViewed, entries)
    event = failed()
    bus.publish(event)
    bus.publish(LoginSucceeded(user_id=uuid4()))
    assert logins.received == [event] and entries.received == []


def test_subscribing_to_a_base_class_receives_its_subclasses_once():
    bus, audit = SecurityEventBus(), Collector()
    bus.subscribe(SecurityEvent, audit)
    bus.subscribe(EntryEvent, audit)  # same subscriber twice through the hierarchy
    event = EntryViewed(user_id=uuid4(), entry_id=uuid4())
    bus.publish(event)
    assert audit.received == [event]


def test_a_subscriber_can_publish_further_events():
    """LockoutPolicy publishes AccountLocked while handling LoginFailed."""
    bus, audit = SecurityEventBus(), Collector()
    user = uuid4()

    class Lockout:
        def on_event(self, event: SecurityEvent) -> None:
            bus.publish(AccountLocked(user_id=user, until=datetime.now(UTC) + timedelta(minutes=5)))

    bus.subscribe(SecurityEvent, audit)
    bus.subscribe(LoginFailed, Lockout())
    bus.publish(failed(user))
    assert [e.name for e in audit.received] == ["LoginFailed", "AccountLocked"]
    assert [e.name for e in bus.published] == ["LoginFailed", "AccountLocked"]


def test_events_are_immutable_and_carry_no_secret():
    event = failed()
    try:
        event.username = "mallory"  # type: ignore[misc]
    except AttributeError:
        pass
    else:  # pragma: no cover
        raise AssertionError("events must be frozen")
    assert "password" not in event.details()
