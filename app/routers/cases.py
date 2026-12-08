from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Query, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session as DBSession

from app.dependencies import (
    AuthContext,
    assert_session_csrf,
    get_client_ip,
    get_db,
    require_admin_page,
    require_page_auth,
)
from app.schemas import reject_unexpected_form_fields
from app.services.accounts import list_active_investigators
from app.services.authz import get_authorized_case
from app.services.cases import (
    CaseServiceError,
    assign_case_member,
    create_case,
    list_case_members,
    remove_case_member,
)
from app.services.workspace import (
    list_accessible_cases_paginated,
    list_case_evidence_paginated,
)

router = APIRouter(prefix="/cases", tags=["cases"])


def _base_context(request: Request, auth: AuthContext, page_title: str) -> dict[str, object]:
    settings = request.app.state.settings
    return {
        "page_title": page_title,
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "environment": settings.env,
        "auth": auth,
    }


@router.get("", response_class=HTMLResponse)
def cases_list_page(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """List cases accessible to the signed-in user with search and pagination."""
    templates = request.app.state.templates
    cases, pagination = list_accessible_cases_paginated(db, auth.user, q=q, page=page)
    return templates.TemplateResponse(
        request=request,
        name="cases/list.html",
        context={
            **_base_context(request, auth, "Cases"),
            "cases": cases,
            "pagination": pagination,
            "q": q,
            "error_message": None,
        },
    )


@router.post("", response_class=HTMLResponse)
async def cases_create_submit(
    request: Request,
    case_number: str = Form(default=""),
    title: str = Form(default=""),
    description: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Create a new case (administrators only)."""
    await reject_unexpected_form_fields(
        request, {"case_number", "title", "description", "csrf_token"}
    )
    assert_session_csrf(auth, csrf_token)
    try:
        case = create_case(
            db,
            case_number=case_number,
            title=title,
            description=description,
            actor=auth.user,
            ip_address=get_client_ip(request),
        )
    except CaseServiceError as exc:
        templates = request.app.state.templates
        cases, pagination = list_accessible_cases_paginated(db, auth.user)
        return templates.TemplateResponse(
            request=request,
            name="cases/list.html",
            context={
                **_base_context(request, auth, "Cases"),
                "cases": cases,
                "pagination": pagination,
                "q": "",
                "error_message": str(exc),
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return RedirectResponse(url=f"/cases/{case.id}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{case_id}", response_class=HTMLResponse)
def case_detail_page(
    request: Request,
    case_id: str,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Show case metadata, assignments, and searchable paginated evidence (404 if unassigned)."""
    case = get_authorized_case(db, auth.user, case_id)
    members = list_case_members(db, case.id)
    assigned_ids = {user.id for _, user in members}
    available_investigators = (
        [u for u in list_active_investigators(db) if u.id not in assigned_ids]
        if auth.user.is_admin
        else []
    )
    evidence_items, pagination = list_case_evidence_paginated(db, case.id, q=q, page=page)
    settings = request.app.state.settings

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="cases/detail.html",
        context={
            **_base_context(request, auth, f"Case {case.case_number}"),
            "case": case,
            "members": members,
            "available_investigators": available_investigators,
            "evidence_items": evidence_items,
            "pagination": pagination,
            "q": q,
            "max_upload_mib": round(settings.max_upload_bytes / (1024 * 1024), 2),
            "storage_quota_mib": round(settings.storage_quota_bytes / (1024 * 1024), 2),
            "error_message": None,
        },
    )


@router.post("/{case_id}/members")
def case_assign_member_submit(
    request: Request,
    case_id: str,
    user_id: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Assign an investigator to a case (administrators only)."""
    assert_session_csrf(auth, csrf_token)
    get_authorized_case(db, auth.user, case_id)
    try:
        assign_case_member(
            db,
            case_id=case_id,
            user_id=user_id,
            actor=auth.user,
            ip_address=get_client_ip(request),
        )
    except CaseServiceError as exc:
        case = get_authorized_case(db, auth.user, case_id)
        members = list_case_members(db, case.id)
        assigned_ids = {user.id for _, user in members}
        available_investigators = [
            u for u in list_active_investigators(db) if u.id not in assigned_ids
        ]
        evidence_items, pagination = list_case_evidence_paginated(db, case.id)
        settings = request.app.state.settings
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name="cases/detail.html",
            context={
                **_base_context(request, auth, f"Case {case.case_number}"),
                "case": case,
                "members": members,
                "available_investigators": available_investigators,
                "evidence_items": evidence_items,
                "pagination": pagination,
                "q": "",
                "max_upload_mib": round(settings.max_upload_bytes / (1024 * 1024), 2),
                "storage_quota_mib": round(settings.storage_quota_bytes / (1024 * 1024), 2),
                "error_message": str(exc),
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{case_id}/members/{user_id}/remove")
def case_remove_member_submit(
    request: Request,
    case_id: str,
    user_id: str,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Remove an investigator's assignment from a case (administrators only)."""
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    try:
        remove_case_member(
            db,
            case_id=case_id,
            user_id=user_id,
            actor=auth.user,
            ip_address=get_client_ip(request),
        )
    except CaseServiceError as exc:
        members = list_case_members(db, case.id)
        assigned_ids = {user.id for _, user in members}
        available_investigators = [
            u for u in list_active_investigators(db) if u.id not in assigned_ids
        ]
        evidence_items, pagination = list_case_evidence_paginated(db, case.id)
        settings = request.app.state.settings
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name="cases/detail.html",
            context={
                **_base_context(request, auth, f"Case {case.case_number}"),
                "case": case,
                "members": members,
                "available_investigators": available_investigators,
                "evidence_items": evidence_items,
                "pagination": pagination,
                "q": "",
                "max_upload_mib": round(settings.max_upload_bytes / (1024 * 1024), 2),
                "storage_quota_mib": round(settings.storage_quota_bytes / (1024 * 1024), 2),
                "error_message": str(exc),
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return RedirectResponse(url=f"/cases/{case_id}", status_code=status.HTTP_303_SEE_OTHER)
