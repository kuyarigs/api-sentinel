"""Authentication, bounded rate limiting, and audit-event storage."""
from __future__ import annotations

import hmac
import threading
import time
from collections import OrderedDict, deque
from typing import Any


class SecurityState:
    """Process-local security state with bounded client and event storage."""

    def __init__(
        self,
        api_key: str,
        rate_limit: int,
        event_limit: int,
        max_clients: int = 10_000,
    ) -> None:
        if rate_limit < 1 or event_limit < 1 or max_clients < 1:
            raise ValueError("rate_limit, event_limit, and max_clients must be positive")
        self._api_key = api_key
        self._rate_limit = rate_limit
        self._max_clients = max_clients
        self._events: deque[dict[str, Any]] = deque(maxlen=event_limit)
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def authenticate(self, supplied_key: str | None) -> bool:
        return isinstance(supplied_key, str) and hmac.compare_digest(
            supplied_key.encode("utf-8"), self._api_key.encode("utf-8")
        )

    def allow_request(self, client_id: str, now: float | None = None) -> bool:
        current = time.monotonic() if now is None else now
        cutoff = current - 60.0
        with self._lock:
            timestamps = self._requests.get(client_id)
            if timestamps is None:
                if len(self._requests) >= self._max_clients:
                    self._requests.popitem(last=False)
                timestamps = deque()
                self._requests[client_id] = timestamps
            else:
                self._requests.move_to_end(client_id)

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

    @property
    def tracked_client_count(self) -> int:
        with self._lock:
            return len(self._requests)
