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
| `API_SENTINEL_MAX_CLIENTS` | 10,000 | Maximum client IDs held by the in-memory rate limiter |
| `API_SENTINEL_MAX_REQUEST_BYTES` | 1,048,576 | Maximum request-body size in bytes (1 MiB) |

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

## 5. Multi-worker warning

The current rate limiter and audit history are process-local. Multiple workers or replicas each maintain separate counters and event histories. Restarting a process clears both. Do not represent these controls as a global quota or durable audit trail.

For multi-worker deployment, move rate-limit state to a shared atomic backend and audit events to protected durable storage before relying on them operationally.

## 6. Readiness checklist

- [ ] Unique API key injected from a secret manager.
- [ ] HTTPS enforced at ingress.
- [ ] Edge body-size and timeout limits configured.
- [ ] Ingress access restricted.
- [ ] Debug/reload disabled.
- [ ] No secrets in source, logs, or CI output.
- [ ] Dependency updates and vulnerability alerts enabled.
- [ ] Monitoring and incident response defined.
- [ ] Shared rate-limit and durable audit architecture implemented if multiple workers are used.
- [ ] Deployment-specific security testing completed.

A checked checklist is an operator attestation, not an automated security certification.
