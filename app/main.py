"""API Sentinel HTTP application."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Annotated, Any, Callable

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import JSONResponse

from app.config import get_settings, positive_int
from app.security import SecurityState


class RequestBodyLimitMiddleware:
    """Buffer HTTP request bodies only up to a configured byte limit."""

    def __init__(self, app: Callable[..., Any], max_body_bytes: int) -> None:
        if max_body_bytes < 1:
            raise ValueError("max_body_bytes must be positive")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        chunks: list[dict[str, Any]] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue

            total += len(message.get("body", b""))
            if total > self.max_body_bytes:
                response = JSONResponse(
                    status_code=413,
                    content={"detail": "Request body exceeds the configured size limit."},
                )
                await response(scope, receive, send)
                return

            chunks.append(message)
            if not message.get("more_body", False):
                break

        chunk_index = 0

        async def replay_receive() -> dict[str, Any]:
            nonlocal chunk_index
            if chunk_index < len(chunks):
                message = chunks[chunk_index]
                chunk_index += 1
                return message
            return await receive()

        await self.app(scope, replay_receive, send)


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    payload: dict[str, Any] = Field(max_length=50)


class InspectResponse(BaseModel):
    accepted: bool
    client_id: str
    payload_keys: list[str]
    message: str


def create_app(state: SecurityState | None = None, max_request_bytes: int = 1_048_576) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if state is None:
            settings = get_settings()
            app.state.security = SecurityState(
                str(settings["api_key"]),
                int(settings["rate_limit"]),
                int(settings["event_limit"]),
                int(settings["max_clients"]),
                int(settings["auth_failure_limit"]),
                int(settings["auth_failure_window"]),
            )
        else:
            app.state.security = state
        yield

    app = FastAPI(
        title="API Sentinel",
        version="1.3.0",
        description="A defensive API request-validation and security-audit demonstration.",
        lifespan=lifespan,
    )
    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=max_request_bytes)

    def get_security(request: Request) -> SecurityState:
        return request.app.state.security

    def require_api_key(
        request: Request,
        x_api_key: Annotated[str | None, Header()] = None,
        security: SecurityState = Depends(get_security),
    ) -> SecurityState:
        peer_id = request.client.host if request.client is not None else "unknown-peer"
        if not security.authenticate(x_api_key):
            retry_after = security.record_auth_failure(peer_id)
            security.record_event("authentication_failure", "unknown", "Missing or invalid API key")
            if retry_after is not None:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many failed authentication attempts",
                    headers={"Retry-After": str(retry_after)},
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        security.clear_auth_failures(peer_id)
        return security

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "api-sentinel"}

    @app.post("/v1/inspect", response_model=InspectResponse)
    def inspect_request(
        body: InspectRequest,
        security: SecurityState = Depends(require_api_key),
    ) -> InspectResponse:
        if not security.allow_request(body.client_id):
            security.record_event("rate_limit", body.client_id, "Request limit exceeded")
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded",
                headers={"Retry-After": "60"},
            )
        security.record_event("request_accepted", body.client_id, "Validated request inspected")
        return InspectResponse(
            accepted=True,
            client_id=body.client_id,
            payload_keys=sorted(body.payload.keys()),
            message="Request passed structural validation.",
        )

    @app.get("/v1/events")
    def list_events(
        limit: int = 100,
        security: SecurityState = Depends(require_api_key),
    ) -> dict[str, Any]:
        if not 1 <= limit <= 100:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 100")
        return {"events": security.recent_events(limit)}

    return app


app = create_app(
    max_request_bytes=positive_int("API_SENTINEL_MAX_REQUEST_BYTES", 1_048_576)
)
