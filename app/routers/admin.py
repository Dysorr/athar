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
)
from app.services.accounts import AccountError, create_user, disable_user, enable_user
from app.services.workspace import list_users_paginated

router = APIRouter(prefix="/admin", tags=["admin"])


def _render_accounts(
    request: Request,
    auth: AuthContext,
    db: DBSession,
    *,
    q: str = "",
    page: int = 1,
    error_message: str | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    settings = request.app.state.settings
    templates = request.app.state.templates
    users, pagination = list_users_paginated(db, q=q, page=page)
    return templates.TemplateResponse(
        request=request,
        name="admin/accounts.html",
        context={
            "page_title": "User Administration",
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "environment": settings.env,
            "auth": auth,
            "users": users,
            "pagination": pagination,
            "q": q,
            "error_message": error_message,
        },
        status_code=status_code,
    )


@router.get("/accounts", response_class=HTMLResponse)
def admin_accounts_page(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Display local account management console (administrators only)."""
    return _render_accounts(request, auth, db, q=q, page=page)


@router.post("/accounts", response_class=HTMLResponse)
def admin_create_account_submit(
    request: Request,
    username: str = Form(default=""),
    full_name: str = Form(default=""),
    email: str = Form(default=""),
    role: str = Form(default="investigator"),
    password: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Create a local account (administrators only)."""
    assert_session_csrf(auth, csrf_token)
    try:
        create_user(
            db,
            username=username,
            full_name=full_name,
            email=email or None,
            role=role,
            password=password,
            actor_id=auth.user.id,
            ip_address=get_client_ip(request),
        )
    except AccountError as exc:
        return _render_accounts(
            request,
            auth,
            db,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    return RedirectResponse(url="/admin/accounts", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/accounts/{user_id}/disable")
def admin_disable_account_submit(
    request: Request,
    user_id: str,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Disable an account and revoke its sessions without deleting historical identity."""
    assert_session_csrf(auth, csrf_token)
    try:
        disable_user(
            db,
            target_user_id=user_id,
            actor=auth.user,
            ip_address=get_client_ip(request),
        )
    except AccountError as exc:
        return _render_accounts(
            request,
            auth,
            db,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return RedirectResponse(url="/admin/accounts", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/accounts/{user_id}/enable")
def admin_enable_account_submit(
    request: Request,
    user_id: str,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_admin_page),
    db: DBSession = Depends(get_db),
) -> Response:
    """Re-enable a previously disabled account."""
    assert_session_csrf(auth, csrf_token)
    try:
        enable_user(
            db,
            target_user_id=user_id,
            actor=auth.user,
            ip_address=get_client_ip(request),
        )
    except AccountError as exc:
        return _render_accounts(
            request,
            auth,
            db,
            error_message=str(exc),
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return RedirectResponse(url="/admin/accounts", status_code=status.HTTP_303_SEE_OTHER)
