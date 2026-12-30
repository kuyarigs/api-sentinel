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
        auth_failure_limit: int = 5,
        auth_failure_window: int = 60,
    ) -> None:
        if min(rate_limit, event_limit, max_clients, auth_failure_limit, auth_failure_window) < 1:
            raise ValueError("security limits and windows must be positive")
        self._api_key = api_key
        self._rate_limit = rate_limit
        self._max_clients = max_clients
        self._auth_failure_limit = auth_failure_limit
        self._auth_failure_window = float(auth_failure_window)
        self._events: deque[dict[str, Any]] = deque(maxlen=event_limit)
        self._requests: OrderedDict[str, deque[float]] = OrderedDict()
        self._auth_failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def authenticate(self, supplied_key: str | None) -> bool:
        return isinstance(supplied_key, str) and hmac.compare_digest(
            supplied_key.encode("utf-8"), self._api_key.encode("utf-8")
        )

    def record_auth_failure(self, peer_id: str, now: float | None = None) -> int | None:
        """Record a failed key attempt; return retry seconds when the peer is throttled."""
        current = time.monotonic() if now is None else now
        cutoff = current - self._auth_failure_window
        with self._lock:
            failures = self._auth_failures.get(peer_id)
            if failures is None:
                if len(self._auth_failures) >= self._max_clients:
                    self._auth_failures.popitem(last=False)
                failures = deque()
                self._auth_failures[peer_id] = failures
            else:
                self._auth_failures.move_to_end(peer_id)

            while failures and failures[0] <= cutoff:
                failures.popleft()

            if len(failures) >= self._auth_failure_limit:
                return max(1, int(failures[0] + self._auth_failure_window - current + 0.999))

            failures.append(current)
            if len(failures) >= self._auth_failure_limit:
                return max(1, int(failures[0] + self._auth_failure_window - current + 0.999))
            return None

    def clear_auth_failures(self, peer_id: str) -> None:
        with self._lock:
            self._auth_failures.pop(peer_id, None)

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

    @property
    def tracked_auth_peer_count(self) -> int:
        with self._lock:
            return len(self._auth_failures)
