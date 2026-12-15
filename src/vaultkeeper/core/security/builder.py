"""SecurityChainBuilder: Builder pattern for the security chains.

Each route group needs a different chain. The builder creates the handlers
step by step from a declarative configuration, so the order of the security
checks is written in one readable place (see ``vaultkeeper.app.CHAIN_CONFIG``)
and a test can verify it for every group.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from typing import Any, Self

from vaultkeeper.core.security.handlers import SecurityHandler

HandlerFactory = Callable[..., SecurityHandler]
#: group name -> ordered list of (handler name, parameters)
ChainConfig = Mapping[str, Sequence[tuple[str, Mapping[str, Any]]]]


class UnknownHandlerError(KeyError):
    pass


class SecurityChainBuilder:
    def __init__(self, registry: Mapping[str, HandlerFactory], config: ChainConfig):
        self._registry = dict(registry)
        self._config = config
        self._head: SecurityHandler | None = None
        self._tail: SecurityHandler | None = None

    def add(self, name: str, **params: Any) -> Self:
        """Create handler ``name`` and link it after the previous one."""
        try:
            factory = self._registry[name]
        except KeyError as exc:
            raise UnknownHandlerError(name) from exc
        handler = factory(**params)
        if self._tail is None:
            self._head = handler
        else:
            self._tail.set_next(handler)
        self._tail = handler
        return self

    def build(self) -> SecurityHandler:
        """Return the first handler and reset the builder for the next chain."""
        if self._head is None:
            raise ValueError("a security chain needs at least one handler")
        head = self._head
        self._head = self._tail = None
        return head

    def for_group(self, group: str) -> SecurityHandler:
        for name, params in self._config[group]:
            self.add(name, **params)
        return self.build()

    def build_all(self) -> dict[str, SecurityHandler]:
        return {group: self.for_group(group) for group in self._config}


def chain_names(head: SecurityHandler) -> list[str]:
    """Class names of the handlers of a chain, in order (for tests and docs)."""
    names: list[str] = []
    handler: SecurityHandler | None = head
    while handler is not None:
        names.append(type(handler).__name__)
        handler = handler.next
    return names
