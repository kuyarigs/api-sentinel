# Security Assessment — API Sentinel

**Assessment type:** Portfolio-level design review  
**Version reviewed:** 1.2.0  
**Status:** Demonstration project; not production-certified  
**Last reviewed:** 2026-12-30

## 1. System summary

API Sentinel is a small FastAPI service with three HTTP endpoints:

- `GET /health`: public liveness response.
- `POST /v1/inspect`: API-key-protected request validation and inspection.
- `GET /v1/events`: API-key-protected access to recent in-memory audit events.

The service uses one shared API key, process-local rolling-window counters, bounded client tracking, bounded audit-event storage, and a request-body byte limit.

## 2. Assets and trust boundaries

### Assets
- API key used to authorize protected endpoints.
- Availability and memory capacity of the API process.
- Integrity and confidentiality of audit-event records.
- Correctness of request-validation and rate-limit decisions.

### Trust boundaries
- Internet/client traffic entering the ASGI application.
- Environment variables supplied by the deployment operator.
- Application process memory, which stores rate-limit counters and audit events.
- Reverse proxy or ingress infrastructure, if deployed.

## 3. Threat model

| Threat | Potential impact | Current control | Residual risk |
|---|---|---|---|
| Missing or incorrect API key | Unauthorized access to protected endpoints | API-key dependency; constant-time comparison | Shared-key theft or leakage remains possible |
| Brute-force key guessing | Unauthorized access if a key is guessed | Per-client request limit on inspection endpoint | Authentication failures are not independently throttled; upstream controls are required |
| Oversized request body | Memory or CPU exhaustion | ASGI body limit; HTTP 413 | Upstream buffering may occur before the app; proxy limits are also needed |
| Malformed or unexpected JSON | Parser errors or unexpected application behavior | Pydantic validation; unknown top-level fields rejected | Deeply nested JSON and parser resource use still warrant gateway-level limits |
| Client-ID churn | Rate-limit state growth | Bounded LRU client map | Eviction can reset a client's effective quota |
| Audit-event flooding | Memory growth or loss of useful history | Bounded event deque | High-volume events can overwrite older evidence |
| Process restart or multi-worker deployment | Inconsistent rate limits and missing history | Limitation documented | No shared state or durable audit store |
| Secret exposure through logs or source control | Credential compromise | Secret is not intentionally logged; environment-based configuration | Operators can still leak secrets through shell history, CI output, crash reports, or misconfiguration |
| Unencrypted network traffic | API-key interception | Deployment guidance requires TLS | TLS is not configured by the local development server |

## 4. Security controls

- API key must be at least 24 characters and cannot be a placeholder or whitespace-padded.
- API-key comparison uses `hmac.compare_digest`.
- Protected routes reject missing and invalid keys with HTTP 401.
- Request schema rejects unknown top-level fields and constrains client ID and payload key count.
- Request bodies are limited to 1 MiB by default; the limit is configurable.
- Per-client rolling-window request tracking has a maximum number of tracked clients.
- Audit-event storage is bounded and does not include submitted API-key values.
- CI runs automated tests on Python 3.10 through 3.13.

## 5. Residual risks and out-of-scope controls

This project does not currently provide:
- User accounts, roles, scoped credentials, or per-key revocation.
- Key rotation workflow or managed secret storage.
- Independent throttling of failed authentication attempts.
- Distributed rate limiting across processes or replicas.
- Durable, tamper-resistant audit storage.
- TLS termination, WAF, DDoS protection, or network segmentation.
- Request deadlines, concurrency limits, or comprehensive observability.
- Formal penetration testing, independent audit, or production certification.

These are known limitations, not claims that the service is secure against all attacks.

## 6. Recommended production architecture

Before public production use:

1. Terminate TLS at a maintained ingress or reverse proxy.
2. Enforce body-size, connection, timeout, and request-rate limits at the edge.
3. Replace the shared static API key with managed identity or individually scoped, revocable credentials.
4. Store secrets in a managed secret store and define a rotation procedure.
5. Move rate-limit counters to a shared atomic store such as Redis.
6. Forward audit events to protected durable storage with access controls and retention policy.
7. Add structured metrics, alerting, dependency scanning, and an incident-response procedure.
8. Conduct independent security testing against the actual deployment.

## 7. Assessment conclusion

API Sentinel demonstrates several foundational defensive controls suitable for a software portfolio: authentication, strict request validation, bounded request bodies, bounded in-memory state, and automated regression testing.

It should be described as a **security-focused API demonstration**, not as a hardened production gateway or a substitute for a WAF, identity provider, or DDoS protection service.
