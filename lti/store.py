"""Short-lived server-side storage with TTL.

Two things MUST be persisted server-side across the OIDC round trip:
  - the (state, nonce) pair generated at login, so we can verify the launch and
    prevent nonce replay, and
  - the validated launch data, so subsequent requests (e.g. submitting a deep
    link, posting a grade) can find the context without re-validating.

This in-memory implementation is fine for a single-process reference tool. The
moment you run more than one worker/node, swap `TTLStore` for a Redis-backed
implementation that shares state — otherwise you get the classic
"launch has expired or already been consumed" errors when a launch lands on a
different node than the login. The interface below is intentionally Redis-shaped
(get/set/delete) to make that swap mechanical.
"""
from __future__ import annotations

import threading
import time
from typing import Any


class TTLStore:
    def __init__(self):
        self._data: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def set(self, key: str, value: Any, ttl_seconds: int) -> None:
        with self._lock:
            self._data[key] = (time.monotonic() + ttl_seconds, value)

    def get(self, key: str) -> Any | None:
        with self._lock:
            entry = self._data.get(key)
            if not entry:
                return None
            expires_at, value = entry
            if time.monotonic() > expires_at:
                self._data.pop(key, None)
                return None
            return value

    def pop(self, key: str) -> Any | None:
        """Get and delete in one step — used to consume a nonce exactly once."""
        with self._lock:
            entry = self._data.pop(key, None)
            if not entry:
                return None
            expires_at, value = entry
            return value if time.monotonic() <= expires_at else None

    def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)
