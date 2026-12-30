"""Security edge-case regression tests."""
import pytest
from fastapi.testclient import TestClient

from app.config import get_settings, positive_int
from app.main import create_app
from app.security import SecurityState


VALID_KEY = "test-secret-key-with-more-than-24-chars"


def test_missing_and_invalid_api_keys_are_rejected():
    with TestClient(create_app(SecurityState(VALID_KEY, 10, 20))) as client:
        for headers in ({}, {"X-API-Key": ""}, {"X-API-Key": "incorrect-key"}):
            response = client.get("/v1/events", headers=headers)
            assert response.status_code == 401
            assert response.headers["www-authenticate"] == "ApiKey"


def test_malformed_json_is_rejected_without_server_error():
    with TestClient(create_app(SecurityState(VALID_KEY, 10, 20))) as client:
        response = client.post(
            "/v1/inspect",
            headers={"X-API-Key": VALID_KEY, "Content-Type": "application/json"},
            content=b'{"client_id":',
        )
    assert response.status_code == 422


def test_invalid_payload_shape_is_rejected():
    with TestClient(create_app(SecurityState(VALID_KEY, 10, 20))) as client:
        response = client.post(
            "/v1/inspect",
            headers={"X-API-Key": VALID_KEY},
            json={"client_id": "demo", "payload": ["not", "an", "object"]},
        )
    assert response.status_code == 422


def test_payload_with_more_than_50_keys_is_rejected():
    payload = {f"key-{index}": index for index in range(51)}
    with TestClient(create_app(SecurityState(VALID_KEY, 10, 20))) as client:
        response = client.post(
            "/v1/inspect",
            headers={"X-API-Key": VALID_KEY},
            json={"client_id": "demo", "payload": payload},
        )
    assert response.status_code == 422


@pytest.mark.parametrize("raw", ["0", "-1", "abc", "1.5"])
def test_positive_int_rejects_invalid_environment_values(monkeypatch, raw):
    monkeypatch.setenv("TEST_LIMIT", raw)
    with pytest.raises(RuntimeError, match="TEST_LIMIT"):
        positive_int("TEST_LIMIT", 5)


def test_positive_int_uses_default_when_unset(monkeypatch):
    monkeypatch.delenv("TEST_LIMIT", raising=False)
    assert positive_int("TEST_LIMIT", 7) == 7


@pytest.mark.parametrize("key", ["", "short", "replace-with-a-real-secret-value", " " + VALID_KEY])
def test_settings_reject_weak_or_malformed_api_keys(monkeypatch, key):
    monkeypatch.setenv("API_SENTINEL_KEY", key)
    with pytest.raises(RuntimeError, match="API_SENTINEL_KEY"):
        get_settings()


def test_settings_accept_valid_key_and_defaults(monkeypatch):
    monkeypatch.setenv("API_SENTINEL_KEY", VALID_KEY)
    for name in (
        "API_SENTINEL_RATE_LIMIT",
        "API_SENTINEL_EVENT_LIMIT",
        "API_SENTINEL_MAX_CLIENTS",
        "API_SENTINEL_MAX_REQUEST_BYTES",
    ):
        monkeypatch.delenv(name, raising=False)
    settings = get_settings()
    assert settings["api_key"] == VALID_KEY
    assert settings["rate_limit"] == 30
    assert settings["event_limit"] == 500
    assert settings["max_clients"] == 10_000
    assert settings["max_request_bytes"] == 1_048_576
    assert settings["auth_failure_limit"] == 5
    assert settings["auth_failure_window"] == 60


def test_settings_accept_auth_throttle_overrides(monkeypatch):
    monkeypatch.setenv("API_SENTINEL_KEY", VALID_KEY)
    monkeypatch.setenv("API_SENTINEL_AUTH_FAILURE_LIMIT", "8")
    monkeypatch.setenv("API_SENTINEL_AUTH_FAILURE_WINDOW", "120")
    settings = get_settings()
    assert settings["auth_failure_limit"] == 8
    assert settings["auth_failure_window"] == 120


@pytest.mark.parametrize("name", ["API_SENTINEL_AUTH_FAILURE_LIMIT", "API_SENTINEL_AUTH_FAILURE_WINDOW"])
@pytest.mark.parametrize("raw", ["0", "-1", "invalid"])
def test_auth_throttle_settings_reject_invalid_values(monkeypatch, name, raw):
    monkeypatch.setenv("API_SENTINEL_KEY", VALID_KEY)
    monkeypatch.setenv(name, raw)
    with pytest.raises(RuntimeError, match=name):
        get_settings()
