from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse

from app.dependencies import AuthContext, get_optional_auth

router = APIRouter(tags=["pages"])

FOUNDATION_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "title": "Local Accounts & Case-Scoped Authorization",
        "status": "Active",
        "description": (
            "Argon2id password hashing, opaque HttpOnly sessions, CSRF protection, login throttling, "
            "and 404 non-disclosure for inaccessible case and evidence identifiers."
        ),
    },
    {
        "title": "Streaming Evidence Intake & SHA-256 Verification",
        "status": "Active",
        "description": (
            "Inert private file storage outside public directories, quota enforcement, "
            "immutable ingestion SHA-256 digests, and on-demand integrity verification."
        ),
    },
    {
        "title": "Explicit Custody Transfers & Tamper-Evident Chain",
        "status": "Active",
        "description": (
            "Two-step custody transfers with optimistic concurrency, append-only amendments, "
            "administrator overrides with reasons, and per-evidence SHA-256 hash chains."
        ),
    },
    {
        "title": "Checkpoints, Printable Reports & Offline Verification",
        "status": "Active",
        "description": (
            "Downloadable custody checkpoints, canonical event exports, printable case/evidence "
            "reports, and a standalone offline verification CLI."
        ),
    },
)

PLANNED_STAGES: tuple[dict[str, str], ...] = ()


@router.get("/", response_class=HTMLResponse)
def home_page(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> HTMLResponse:
    """Render the Athar overview page."""
    templates = request.app.state.templates
    settings = request.app.state.settings
    return templates.TemplateResponse(
        request=request,
        name="home.html",
        context={
            "page_title": "Overview",
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "environment": settings.env,
            "auth": auth,
            "foundation_capabilities": FOUNDATION_CAPABILITIES,
            "planned_stages": PLANNED_STAGES,
        },
    )
