# API Sentinel

API Sentinel is a small, security-focused REST API demonstrating defensive request handling, API-key authentication, rate limiting, input validation, and security-event auditing.

## Status

Initial implementation. The project is a learning and portfolio demonstration, not a drop-in production security gateway. Its in-memory rate limiter and event store are process-local and reset on restart.

## Features

- FastAPI REST API with generated OpenAPI documentation
- API-key authentication using constant-time comparison
- Configurable per-client request rate limit
- Strict request validation and bounded payload sizes
- Security-event recording without storing credentials
- Health endpoint and protected audit-event endpoint
- Automated tests and CI across supported Python versions

## Requirements

- Python 3.10+
- pip

## Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate
pip install -r requirements.txt
```

Set a strong API key before starting the server:

```bash
# macOS/Linux
export API_SENTINEL_KEY="replace-with-a-long-random-secret"
# Windows PowerShell
$env:API_SENTINEL_KEY="replace-with-a-long-random-secret"
```

Run locally:

```bash
uvicorn app.main:app --reload
```

Interactive API documentation is available at `/docs`.

## Endpoints

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| GET | `/health` | None | Liveness check |
| POST | `/v1/inspect` | API key | Validate and classify a submitted request |
| GET | `/v1/events` | API key | Read recent security events |

Send the key in the `X-API-Key` header.

Example:

```bash
curl -X POST http://127.0.0.1:8000/v1/inspect \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $API_SENTINEL_KEY" \
  -d '{"client_id":"demo-client","payload":{"action":"status"}}'
```

## Configuration

- `API_SENTINEL_KEY`: required shared secret; the app refuses to start without it.
- `API_SENTINEL_RATE_LIMIT`: maximum requests per client in a rolling 60-second window (default: 30).
- `API_SENTINEL_EVENT_LIMIT`: maximum in-memory audit events retained (default: 500).

## Security notes

- Never commit real API keys or production secrets.
- Use TLS when deployed; this local development server does not configure HTTPS.
- Use a managed identity provider or hashed, rotated credentials for real deployments.
- The in-memory limiter is not shared across workers or machines. Use Redis or another shared store for distributed deployments.
- The in-memory audit log is not durable. Use a protected, append-only external logging system in production.
- Do not send personal, confidential, or regulated data to the demo endpoint.

## Tests

```bash
python -m pytest -q
```

## License

No license has been selected. All rights reserved unless and until the owner adds a license.
