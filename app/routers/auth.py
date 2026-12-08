from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session as DBSession

from app.dependencies import (
    AuthContext,
    assert_session_csrf,
    get_client_ip,
    get_db,
    get_optional_auth,
    require_page_auth,
)
from app.services.auth import (
    AuthenticationError,
    LoginThrottledError,
    authenticate_user,
    revoke_session,
)
from app.services.security import generate_opaque_token, verify_csrf_token

router = APIRouter(tags=["auth"])


def _render_login(
    request: Request,
    *,
    csrf_token: str,
    status_code: int = status.HTTP_200_OK,
    error_message: str | None = None,
    username: str = "",
) -> HTMLResponse:
    settings = request.app.state.settings
    templates = request.app.state.templates
    response = templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "page_title": "Sign In",
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "environment": settings.env,
            "auth": None,
            "csrf_token": csrf_token,
            "error_message": error_message,
            "username": username,
        },
        status_code=status_code,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        path="/",
    )
    return response


@router.get("/login", response_class=HTMLResponse)
def login_form(
    request: Request,
    auth: AuthContext | None = Depends(get_optional_auth),
) -> Response:
    """Render the local sign-in form with a pre-login CSRF token."""
    if auth is not None:
        return RedirectResponse(url="/cases", status_code=status.HTTP_303_SEE_OTHER)

    settings = request.app.state.settings
    csrf_token = request.cookies.get(settings.csrf_cookie_name) or generate_opaque_token()
    return _render_login(request, csrf_token=csrf_token)


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    username: str = Form(default=""),
    password: str = Form(default=""),
    csrf_token: str = Form(default=""),
    db: DBSession = Depends(get_db),
) -> Response:
    """Authenticate local credentials and issue an HttpOnly opaque session cookie."""
    settings = request.app.state.settings
    cookie_csrf = request.cookies.get(settings.csrf_cookie_name)
    if not verify_csrf_token(cookie_csrf, csrf_token):
        fresh_csrf = generate_opaque_token()
        return _render_login(
            request,
            csrf_token=fresh_csrf,
            status_code=status.HTTP_403_FORBIDDEN,
            error_message="Invalid or missing CSRF token. Please try signing in again.",
            username=username.strip(),
        )

    ip_address = get_client_ip(request)
    user_agent = request.headers.get("user-agent")

    try:
        result = authenticate_user(
            db,
            settings,
            username=username,
            password=password,
            ip_address=ip_address,
            user_agent=user_agent,
        )
    except LoginThrottledError:
        return _render_login(
            request,
            csrf_token=cookie_csrf or generate_opaque_token(),
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            error_message="Too many failed sign-in attempts. Please wait before trying again.",
            username=username.strip(),
        )
    except AuthenticationError:
        return _render_login(
            request,
            csrf_token=cookie_csrf or generate_opaque_token(),
            status_code=status.HTTP_401_UNAUTHORIZED,
            error_message="Invalid username or password.",
            username=username.strip(),
        )

    redirect = RedirectResponse(url="/cases", status_code=status.HTTP_303_SEE_OTHER)
    redirect.set_cookie(
        key=settings.session_cookie_name,
        value=result.raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )
    redirect.delete_cookie(key=settings.csrf_cookie_name, path="/")
    return redirect


@router.post("/logout")
def logout_submit(
    request: Request,
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> RedirectResponse:
    """Revoke the active server-side session and clear the session cookie."""
    assert_session_csrf(auth, csrf_token)
    revoke_session(
        db,
        auth.session,
        actor_id=auth.user.id,
        ip_address=get_client_ip(request),
    )
    settings = request.app.state.settings
    redirect = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    redirect.delete_cookie(key=settings.session_cookie_name, path="/")
    return redirect
