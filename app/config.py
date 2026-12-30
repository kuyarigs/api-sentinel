"""Environment-backed configuration for API Sentinel."""
from __future__ import annotations

import os


def positive_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be a positive integer") from exc
    if value < 1:
        raise RuntimeError(f"{name} must be a positive integer")
    return value


def get_settings() -> dict[str, int | str]:
    key = os.getenv("API_SENTINEL_KEY", "")
    if len(key) < 24 or key.startswith("replace-with-") or key.strip() != key:
        raise RuntimeError("Set API_SENTINEL_KEY to a non-placeholder secret of at least 24 characters.")
    return {
        "api_key": key,
        "rate_limit": positive_int("API_SENTINEL_RATE_LIMIT", 30),
        "event_limit": positive_int("API_SENTINEL_EVENT_LIMIT", 500),
        "max_clients": positive_int("API_SENTINEL_MAX_CLIENTS", 10_000),
        "max_request_bytes": positive_int("API_SENTINEL_MAX_REQUEST_BYTES", 1_048_576),
        "auth_failure_limit": positive_int("API_SENTINEL_AUTH_FAILURE_LIMIT", 5),
        "auth_failure_window": positive_int("API_SENTINEL_AUTH_FAILURE_WINDOW", 60),
    }
