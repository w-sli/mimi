"""Event-loop-local keyed serialization with bounded, reference-counted lock entries."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Hashable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field


class LockPoolFull(PermissionError):
    """Refuse new keys rather than block an unrelated key or grow without a bound."""


@dataclass(slots=True)
class _Entry:
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    users: int = 0


class KeyedLockPool:
    def __init__(self, max_keys: int = 128) -> None:
        if type(max_keys) is not int or max_keys < 1:
            raise ValueError("max_keys must be a positive integer")
        self.max_keys = max_keys
        self._entries: dict[Hashable, _Entry] = {}

    @asynccontextmanager
    async def hold(self, key: Hashable) -> AsyncIterator[None]:
        # No suspension between lookup, reservation, and increment: all users of
        # one exact key (including waiters) retain the same entry until release.
        entry = self._entries.get(key)
        if entry is None:
            if len(self._entries) >= self.max_keys:
                raise LockPoolFull("too many active serialization keys")
            entry = self._entries[key] = _Entry()
        entry.users += 1
        try:
            async with entry.lock:
                yield
        finally:
            entry.users -= 1
            if not entry.users:
                del self._entries[key]
