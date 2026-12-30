"""Authentication abuse-throttling regression tests."""
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import SecurityState


VALID_KEY = "test-secret-key-with-more-than-24-chars"


def test_failed_authentication_is_throttled_independently_of_api_quota():
    state = SecurityState(VALID_KEY, rate_limit=1, event_limit=20, auth_failure_limit=3)
    with TestClient(create_app(state)) as client:
        first = client.get("/v1/events", headers={"X-API-Key": "wrong"})
        second = client.get("/v1/events", headers={"X-API-Key": "wrong"})
        third = client.get("/v1/events", headers={"X-API-Key": "wrong"})
        assert first.status_code == 401
        assert second.status_code == 401
        assert third.status_code == 429
        assert int(third.headers["retry-after"]) > 0

        success = client.get("/v1/events", headers={"X-API-Key": VALID_KEY})
        assert success.status_code == 200


def test_auth_failure_throttle_does_not_consume_valid_request_quota():
    state = SecurityState(VALID_KEY, rate_limit=1, event_limit=20, auth_failure_limit=2)
    with TestClient(create_app(state)) as client:
        client.get("/v1/events", headers={"X-API-Key": "wrong"})
        client.get("/v1/events", headers={"X-API-Key": "wrong"})
        response = client.post(
            "/v1/inspect",
            headers={"X-API-Key": VALID_KEY},
            json={"client_id": "real-client", "payload": {}},
        )
    assert response.status_code == 200


def test_auth_failure_window_expires():
    state = SecurityState(VALID_KEY, 1, 10, auth_failure_limit=2, auth_failure_window=10)
    assert state.record_auth_failure("peer-a", now=100) is None
    assert state.record_auth_failure("peer-a", now=101) is not None
    assert state.record_auth_failure("peer-a", now=111) is None


def test_auth_failure_tracking_is_bounded():
    state = SecurityState(VALID_KEY, 1, 10, max_clients=2, auth_failure_limit=1)
    state.record_auth_failure("peer-a", now=10)
    state.record_auth_failure("peer-b", now=10)
    state.record_auth_failure("peer-c", now=10)
    assert state.tracked_auth_peer_count == 2


def test_successful_authentication_clears_only_that_peer():
    state = SecurityState(VALID_KEY, 1, 10, auth_failure_limit=2)
    state.record_auth_failure("peer-a", now=10)
    state.record_auth_failure("peer-b", now=10)
    state.clear_auth_failures("peer-a")
    assert state.tracked_auth_peer_count == 1
