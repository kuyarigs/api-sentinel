# Deployment and Operations Guide

API Sentinel is a portfolio demonstration. This guide describes a safer deployment baseline; it does not certify the service for production.

## 1. Runtime configuration

Required:
- `API_SENTINEL_KEY`: unique random secret, at least 24 characters.

Optional positive integer settings:

| Variable | Default | Meaning |
|---|---:|---|
| `API_SENTINEL_RATE_LIMIT` | 30 | Requests per client ID in a rolling 60-second window |
| `API_SENTINEL_EVENT_LIMIT` | 500 | Maximum audit events retained in process memory |
| `API_SENTINEL_MAX_CLIENTS` | 10,000 | Maximum tracked client IDs and authentication peers |
| `API_SENTINEL_MAX_REQUEST_BYTES` | 1,048,576 | Maximum request-body size in bytes (1 MiB) |
| `API_SENTINEL_AUTH_FAILURE_LIMIT` | 5 | Failed API-key attempts per peer before throttling |
| `API_SENTINEL_AUTH_FAILURE_WINDOW` | 60 | Failed-authentication rolling window in seconds |

Invalid or non-positive integer settings cause startup configuration to fail.

## 2. Generate a development key

macOS/Linux:

```bash
export API_SENTINEL_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

PowerShell:

```powershell
$env:API_SENTINEL_KEY = python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Do not commit the key, paste it into issues, or print it in CI logs. Use a secret manager in hosted environments.

## 3. Local run

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`.

The example binds to loopback for local development. Do not expose the development server directly to the public internet.

## 4. Deployment baseline

For any hosted deployment:
- Put the application behind a maintained reverse proxy or ingress.
- Terminate HTTPS/TLS at the ingress and redirect or reject plaintext traffic.
- Configure request-body size limits at both ingress and application layers.
- Set connection, read, and idle timeouts.
- Restrict inbound network access to the ingress.
- Inject the API key through the platform's secret mechanism.
- Keep debug mode and development reload disabled.
- Pin and regularly review dependencies; update them through tested changes.
- Avoid logging authorization headers, API keys, or request payloads containing sensitive data.
- Monitor 401, 413, 422, and 429 response rates and application resource usage.

## 5. Authentication throttling and proxy identity

Failed API-key attempts are limited by the direct peer address observed by the ASGI application. The default is five failures in 60 seconds, after which the peer receives HTTP 429 and a `Retry-After` header. A successful authentication clears that peer's failure counter.

When behind a reverse proxy, configure trusted proxy handling using an explicit proxy allowlist. Do not trust arbitrary `X-Forwarded-For` or other client-supplied forwarding headers. Incorrect proxy configuration can cause all users to share one peer identity or allow spoofed identities.

The authentication-failure limiter is process-local and bounded. It is not a distributed brute-force defense and can be bypassed by a distributed attacker or state eviction under high peer churn. Keep edge/WAF throttling enabled for hosted deployments.

## 6. Multi-worker warning

The current rate limiter, failed-authentication tracking, and audit history are process-local. Multiple workers or replicas each maintain separate counters and event histories. Restarting a process clears them. Do not represent these controls as global quotas or durable audit trails.

For multi-worker deployment, move rate-limit state to a shared atomic backend and audit events to protected durable storage before relying on them operationally.

## 7. Readiness checklist

- [ ] Unique API key injected from a secret manager.
- [ ] HTTPS enforced at ingress.
- [ ] Edge body-size and timeout limits configured.
- [ ] Ingress access restricted.
- [ ] Trusted proxy allowlist and client-IP handling configured.
- [ ] Debug/reload disabled.
- [ ] No secrets in source, logs, or CI output.
- [ ] Dependency updates and vulnerability alerts enabled.
- [ ] Monitoring and incident response defined.
- [ ] Shared rate-limit and durable audit architecture implemented if multiple workers are used.
- [ ] Deployment-specific security testing completed.

A checked checklist is an operator attestation, not an automated security certification.
