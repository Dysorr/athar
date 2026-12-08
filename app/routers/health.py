from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.services.health import get_health_payload

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(request: Request) -> JSONResponse:
    """Return minimal service health without exposing secrets or local paths."""
    settings = request.app.state.settings
    engine = getattr(request.app.state, "db_engine", None)
    payload = get_health_payload(settings=settings, engine=engine)
    status_code = 200 if payload["status"] == "ok" else 503
    return JSONResponse(content=payload, status_code=status_code)
