import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import SecurityState


@pytest.fixture
def client():
    state = SecurityState("test-secret-key-with-more-than-24-chars", 2, 20)
    with TestClient(create_app(state)) as test_client:
        yield test_client


def headers():
    return {"X-API-Key": "test-secret-key-with-more-than-24-chars"}


def test_health_is_public(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_inspect_requires_api_key(client):
    response = client.post("/v1/inspect", json={"client_id": "demo", "payload": {}})
    assert response.status_code == 401


def test_valid_request_is_accepted(client):
    response = client.post(
        "/v1/inspect",
        headers=headers(),
        json={"client_id": "demo-client", "payload": {"action": "status"}},
    )
    assert response.status_code == 200
    assert response.json()["accepted"] is True
    assert response.json()["payload_keys"] == ["action"]


def test_extra_fields_are_rejected(client):
    response = client.post(
        "/v1/inspect",
        headers=headers(),
        json={"client_id": "demo", "payload": {}, "unexpected": True},
    )
    assert response.status_code == 422


def test_invalid_client_id_is_rejected(client):
    response = client.post(
        "/v1/inspect",
        headers=headers(),
        json={"client_id": "bad client id", "payload": {}},
    )
    assert response.status_code == 422


def test_rate_limit_returns_429(client):
    payload = {"client_id": "demo", "payload": {}}
    assert client.post("/v1/inspect", headers=headers(), json=payload).status_code == 200
    assert client.post("/v1/inspect", headers=headers(), json=payload).status_code == 200
    assert client.post("/v1/inspect", headers=headers(), json=payload).status_code == 429


def test_events_endpoint_requires_authentication(client):
    assert client.get("/v1/events").status_code == 401


def test_events_endpoint_returns_audit_records(client):
    client.post(
        "/v1/inspect",
        headers=headers(),
        json={"client_id": "demo", "payload": {"action": "read"}},
    )
    response = client.get("/v1/events", headers=headers())
    assert response.status_code == 200
    assert response.json()["events"][0]["event_type"] == "request_accepted"


def test_event_limit_parameter_is_bounded(client):
    response = client.get("/v1/events?limit=101", headers=headers())
    assert response.status_code == 400


def test_authentication_failure_does_not_log_supplied_secret(client):
    client.post(
        "/v1/inspect",
        headers={"X-API-Key": "wrong-sensitive-value"},
        json={"client_id": "demo", "payload": {}},
    )
    events = client.get("/v1/events", headers=headers()).json()["events"]
    assert "wrong-sensitive-value" not in str(events)
