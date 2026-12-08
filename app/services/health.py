from __future__ import annotations

from typing import Literal

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

from app.config import Settings


def get_health_payload(settings: Settings, engine: Engine | None = None) -> dict[str, str]:
    """Build a minimal health status payload containing no secrets or file paths."""
    db_status: Literal["ok", "configured", "unavailable"] = "configured"
    if engine is not None:
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            db_status = "ok"
        except SQLAlchemyError:
            db_status = "unavailable"

    overall: Literal["ok", "degraded"] = "ok" if db_status != "unavailable" else "degraded"
    return {
        "status": overall,
        "service": "athar",
        "version": settings.app_version,
        "database": db_status,
    }
