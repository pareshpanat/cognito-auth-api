"""Per-email limit on how many one-time codes can be requested.

Each OTP flow allows three guesses (see ``lambdas/define_auth_challenge.py``), so
capping the flows per email also caps the guesses against that account, however
many IP addresses the requests come from.

This in-memory version is correct for a single process. With several workers or
instances, implement ``allow`` on a shared store (for example a Redis sorted set
or a DynamoDB counter with a TTL attribute), otherwise each process counts alone.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable


class EmailLimiter:
    """Allow at most ``max_events`` per email in any ``window`` seconds."""

    def __init__(self, max_events: int, window: float, clock: Callable[[], float] = time.monotonic):
        self._max = max_events
        self._window = window
        self._clock = clock
        self._events: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, email: str) -> bool:
        """Record one request and return True, or return False if the email is over its limit."""
        key = email.strip().lower()   # the user pool treats emails as case-insensitive
        with self._lock:
            now = self._clock()
            self._purge(now)
            recent = self._events.get(key, [])
            if len(recent) >= self._max:
                return False   # refused requests are not counted
            self._events[key] = [*recent, now]
            return True

    def _purge(self, now: float) -> None:
        cutoff = now - self._window
        for key, times in list(self._events.items()):
            kept = [t for t in times if t > cutoff]
            if kept:
                self._events[key] = kept
            else:
                del self._events[key]
