# API Sentinel

[![Tests](https://github.com/kuyarigs/api-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/kuyarigs/api-sentinel/actions/workflows/tests.yml)

API Sentinel is a Python REST API demonstrating defensive request handling, API-key authentication, bounded rate limiting, input validation, and security-event auditing.

## Status and scope

Version 1.3.0. This is a portfolio and learning demonstration, not a production security gateway. It uses process-local in-memory state; rate limits and audit events reset on restart and are not shared between workers or machines.

## Features

- FastAPI REST API and generated OpenAPI documentation
- API-key authentication with constant-time comparison
- Independent per-peer throttling for failed API-key attempts
- Configurable failed-authentication threshold and rolling time window
- Per-client rolling 60-second request limits
- Bounded rate-limit and authentication-failure tracking
- Request-body byte limit enforced by ASGI middleware
- Strict request schema validation
- Bounded in-memory security event history
- No credential values written to audit events
- Explicit authentication and rate-limit response headers
- Automated tests and CI on Python 3.10–3.13

## Requirements and setup

Python 3.10 or newer and pip are required.

```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux:
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Set a random API key of at least 24 characters. Do not reuse a real password.

```bash
# macOS/Linux
export API_SENTINEL_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
# Windows PowerShell
$env:API_SENTINEL_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Optional configuration:

- `API_SENTINEL_RATE_LIMIT`: requests per client per rolling 60-second window (default 30).
- `API_SENTINEL_EVENT_LIMIT`: maximum audit events retained (default 500).
- `API_SENTINEL_MAX_CLIENTS`: maximum tracked client IDs and authentication peers (default 10,000).
- `API_SENTINEL_MAX_REQUEST_BYTES`: maximum HTTP request body size in bytes (default 1,048,576; 1 MiB).
- `API_SENTINEL_AUTH_FAILURE_LIMIT`: failed API-key attempts allowed per peer before throttling (default 5).
- `API_SENTINEL_AUTH_FAILURE_WINDOW`: failed-authentication rolling window in seconds (default 60).

Start the development server:

```bash
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` for interactive API documentation.

## Endpoints

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/health` | None | Liveness check |
| POST | `/v1/inspect` | API key | Validate and inspect a JSON request |
| GET | `/v1/events?limit=100` | API key | Read recent security events |

Supply the key using the `X-API-Key` request header.

Example:

```bash
curl -X POST http://127.0.0.1:8000/v1/inspect \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_SENTINEL_KEY" \
  -d '{"client_id":"demo-client","payload":{"action":"status"}}'
```

Successful response:

```json
{
  "accepted": true,
  "client_id": "demo-client",
  "payload_keys": ["action"],
  "message": "Request passed structural validation."
}
```

Invalid or missing credentials return HTTP 401 until the per-peer failed-authentication threshold is reached. Further attempts return HTTP 429 with a `Retry-After` header. Successful authentication clears that peer's failure counter. A request above the configured per-client limit returns HTTP 429. Invalid request bodies return HTTP 422. A body exceeding the configured byte limit returns HTTP 413.

## Security documentation

- [Security assessment and threat model](SECURITY.md)
- [Deployment and operations guide](DEPLOYMENT.md)

The assessment documents trust boundaries, threats, controls, and residual risks. The deployment guide covers configuration and operational safeguards. Neither document is a production security certification.

## Security design notes

- API keys are compared using `hmac.compare_digest`.
- Failed API-key attempts are tracked separately by the direct peer address and throttled using a bounded rolling window. Successful authentication clears that peer's failure history.
- The failed-authentication limiter is independent of the valid-client request quota, so failed attempts do not consume a legitimate client's inspection quota.
- When deployed behind a reverse proxy, configure trusted proxy handling at the ASGI server/ingress boundary. Do not blindly trust client-supplied `X-Forwarded-For` values; otherwise attackers may spoof peer identity and bypass per-peer throttling.
- The failed-authentication limiter is process-local, bounded, and subject to eviction under high peer churn. Multiple workers do not share counters.
- Startup rejects missing, short, placeholder, or whitespace-padded API keys.
- Request bodies are buffered only up to the configured maximum; oversized bodies receive HTTP 413.
- Request bodies reject unknown top-level fields; client IDs and payload key counts are bounded.
- Rate-limit tracking uses a bounded least-recently-used client map. When full, the oldest client entry is evicted; this is a memory-safety tradeoff, not a durable identity-based quota.
- Audit history is bounded, and supplied credential values are never included in authentication-failure event details.
- Use TLS in any deployed environment. The local development server does not configure HTTPS.
- For production, replace the shared static key with managed identities and rotated credentials, use a distributed rate-limit store, and send audit events to protected durable storage.
- Configure an upstream proxy/server body-size limit as defense in depth, and use deployment-specific monitoring and abuse controls before exposing the service publicly.
- Do not submit personal, confidential, or regulated information to this demonstration API.

## Tests

```bash
python -m pytest -q
```

The GitHub Actions workflow runs the test suite on Python 3.10, 3.11, 3.12, and 3.13.

## License

No license has been selected. All rights reserved unless and until the owner adds a license.
