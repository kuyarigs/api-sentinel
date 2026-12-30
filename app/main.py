"""API Sentinel HTTP application."""
from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field

from app.config import get_settings
from app.security import SecurityState


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    client_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    payload: dict[str, Any] = Field(max_length=50)


class InspectResponse(BaseModel):
    accepted: bool
    client_id: str
    payload_keys: list[str]
    message: str


def create_app(state: SecurityState | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if state is None:
            settings = get_settings()
            app.state.security = SecurityState(
                str(settings["api_key"]),
                int(settings["rate_limit"]),
                int(settings["event_limit"]),
                int(settings["max_clients"]),
            )
        else:
            app.state.security = state
        yield

    app = FastAPI(
        title="API Sentinel",
        version="1.1.0",
        description="A defensive API request-validation and security-audit demonstration.",
        lifespan=lifespan,
    )

    def get_security(request: Request) -> SecurityState:
        return request.app.state.security

    def require_api_key(
        x_api_key: Annotated[str | None, Header()] = None,
        security: SecurityState = Depends(get_security),
    ) -> SecurityState:
        if not security.authenticate(x_api_key):
            security.record_event("authentication_failure", "unknown", "Missing or invalid API key")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid API key",
                headers={"WWW-Authenticate": "ApiKey"},
            )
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


app = create_app()
