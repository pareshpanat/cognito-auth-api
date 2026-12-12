"""Short-lived server-side storage for in-flight social logins.

Each entry ties an OAuth ``state`` value to the PKCE verifier and redirect URI
created at the start of the flow. ``pop`` removes the entry, so a ``state`` can
be used once (replay protection) and expires after ``ttl`` seconds.

This in-memory version is correct for a single process. With several workers or
instances, implement the same three methods on top of Redis (``SET key value EX
ttl`` and ``GETDEL``) or DynamoDB with a TTL attribute.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any


class PendingLoginStore:
    def __init__(self, ttl: float = 600.0, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl
        self._clock = clock
        self._items: dict[str, tuple[float, dict[str, Any]]] = {}
        self._lock = threading.Lock()

    def put(self, state: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._purge()
            self._items[state] = (self._clock() + self._ttl, data)

    def pop(self, state: str) -> dict[str, Any] | None:
        with self._lock:
            self._purge()
            entry = self._items.pop(state, None)
        return entry[1] if entry else None

    def _purge(self) -> None:
        now = self._clock()
        for key in [k for k, (expires, _) in self._items.items() if expires <= now]:
            del self._items[key]

    def __len__(self) -> int:
        with self._lock:
            self._purge()
            return len(self._items)
