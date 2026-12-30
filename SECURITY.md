# Security Assessment — API Sentinel

**Assessment type:** Portfolio-level design review  
**Version reviewed:** 1.3.0  
**Status:** Demonstration project; not production-certified  
**Last reviewed:** 2026-12-30

## 1. System summary

API Sentinel is a small FastAPI service with three HTTP endpoints:

- `GET /health`: public liveness response.
- `POST /v1/inspect`: API-key-protected request validation and inspection.
- `GET /v1/events`: API-key-protected access to recent in-memory audit events.

The service uses one shared API key, independent per-peer failed-authentication throttling, process-local rolling-window request counters, bounded tracking maps, bounded audit-event storage, and a request-body byte limit.

## 2. Assets and trust boundaries

Assets include the API key, service availability and memory, audit-event integrity/confidentiality, and correct authorization and quota decisions.

Trust boundaries include untrusted client traffic, deployment environment variables, application process memory, and any reverse proxy or ingress.

## 3. Threat model

| Threat | Potential impact | Current control | Residual risk |
|---|---|---|---|
| Missing or incorrect API key | Unauthorized access | API-key dependency; constant-time comparison | Shared-key theft or leakage remains possible |
| Brute-force key guessing | Credential compromise | Independent per-peer rolling failed-attempt limit; HTTP 429 and Retry-After | Peer identity can be distorted by proxy misconfiguration; distributed attacks and process-local state remain concerns |
| Oversized request body | Memory or CPU exhaustion | ASGI body limit; HTTP 413 | Upstream buffering may occur before the app; proxy limits are also needed |
| Malformed or unexpected JSON | Parser errors or unexpected behavior | Pydantic validation; unknown top-level fields rejected | Deeply nested JSON and parser resource use still warrant gateway-level limits |
| Client-ID churn | Rate-limit state growth | Bounded LRU client map | Eviction can reset a client's effective quota |
| Authentication peer churn | Auth limiter state growth | Bounded LRU peer map | Eviction can reset a peer's failure history |
| Audit-event flooding | Memory growth or loss of useful history | Bounded event deque | High-volume events can overwrite older evidence |
| Process restart or multi-worker deployment | Inconsistent quotas and missing history | Limitations documented | State is process-local and non-durable |
| Secret exposure | Credential compromise | Environment-based configuration; key not intentionally logged | Operators can leak secrets through shell history, CI output, crash reports, or misconfiguration |
| Unencrypted network traffic | API-key interception | Deployment guidance requires TLS | TLS is not configured by local development server |

## 4. Security controls

- API key must be at least 24 characters and cannot be a placeholder or whitespace-padded.
- API-key comparison uses `hmac.compare_digest`.
- Failed authentication attempts are tracked by the direct peer address, independently of the valid-client request quota.
- Default policy throttles after five failed attempts within a 60-second rolling window and returns HTTP 429 with `Retry-After`.
- Successful authentication clears that peer's failure history.
- Failed-authentication tracking is bounded by the configured maximum client count.
- Request schema rejects unknown top-level fields and constrains client ID and payload key count.
- Request bodies are limited to 1 MiB by default.
- Rate-limit and audit-event storage are bounded.
- CI runs automated tests on Python 3.10 through 3.13.

## 5. Residual risks and out-of-scope controls

This project does not currently provide:
- User accounts, roles, scoped credentials, or per-key revocation.
- Key rotation workflow or managed secret storage.
- Distributed failed-authentication throttling across workers or replicas.
- Trusted-proxy configuration or verified client-IP extraction.
- Distributed request quotas or durable, tamper-resistant audit storage.
- TLS termination, WAF, DDoS protection, or network segmentation.
- Request deadlines, concurrency limits, or comprehensive observability.
- Formal penetration testing, independent audit, or production certification.

Per-peer throttling is only as reliable as the peer address supplied by the ASGI server. Behind a proxy, configure trusted proxy handling carefully; never trust arbitrary client-supplied forwarding headers.

## 6. Recommended production architecture

Before public production use:

1. Terminate TLS at a maintained ingress or reverse proxy.
2. Enforce body-size, connection, timeout, and request-rate limits at the edge.
3. Configure a trusted-proxy allowlist and verified client-address extraction.
4. Replace the shared static API key with managed identity or individually scoped, revocable credentials.
5. Store secrets in a managed secret store and define a rotation procedure.
6. Move rate-limit counters to a shared atomic store such as Redis.
7. Forward audit events to protected durable storage with access controls and retention policy.
8. Add structured metrics, alerting, dependency scanning, and an incident-response procedure.
9. Conduct independent security testing against the actual deployment.

## 7. Assessment conclusion

API Sentinel demonstrates foundational defensive controls suitable for a software portfolio: authentication, independent failed-authentication throttling, strict request validation, bounded request bodies, bounded in-memory state, and automated regression tests.

It should be described as a **security-focused API demonstration**, not as a hardened production gateway or a substitute for a WAF, identity provider, or DDoS protection service.
