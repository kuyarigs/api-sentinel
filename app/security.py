"""Authentication, rate limiting, and bounded audit-event storage."""
from __future__ import annotations

import hmac
import threading
import time
from collections import defaultdict, deque
from typing import Any


class SecurityState:
    def __init__(self, api_key: str, rate_limit: int, event_limit: int) -> None:
        self._api_key = api_key
        self._rate_limit = rate_limit
        self._events: deque[dict[str, Any]] = deque(maxlen=event_limit)
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def authenticate(self, supplied_key: str | None) -> bool:
        return isinstance(supplied_key, str) and hmac.compare_digest(
            supplied_key.encode("utf-8"), self._api_key.encode("utf-8")
        )

    def allow_request(self, client_id: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        cutoff = current - 60.0
        with self._lock:
            timestamps = self._requests[client_id]
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if len(timestamps) >= self._rate_limit:
                return False
            timestamps.append(current)
            return True

    def record_event(self, event_type: str, client_id: str, detail: str) -> None:
        event = {
            "timestamp": time.time(),
            "event_type": event_type,
            "client_id": client_id,
            "detail": detail[:200],
        }
        with self._lock:
            self._events.append(event)

    def recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)[-limit:][::-1]
