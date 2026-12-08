from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session as DBSession

from app.models.user import Session, User, UserRole
from app.services.auth import resolve_active_session
from app.services.security import derive_session_csrf_token, verify_csrf_token


class LoginRequiredError(Exception):
    """Raised on browser page routes when a valid authenticated session is missing."""


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: Session
    csrf_token: str


def get_client_ip(request: Request) -> str | None:
    """Return the direct client host IP for throttling and audit context."""
    return request.client.host if request.client else None


def get_db(request: Request) -> Generator[DBSession, None, None]:
    """Provide a request-scoped SQLAlchemy database session."""
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def get_optional_auth(
    request: Request,
    db: DBSession = Depends(get_db),
) -> AuthContext | None:
    """Resolve optional authentication from the HttpOnly session cookie (read-only)."""
    settings = request.app.state.settings
    raw_token = request.cookies.get(settings.session_cookie_name)
    resolved = resolve_active_session(db, raw_token)
    if resolved is None:
        return None
    user, session = resolved
    csrf_token = derive_session_csrf_token(settings, session.id, session.token_hash)
    return AuthContext(user=user, session=session, csrf_token=csrf_token)


def require_page_auth(
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated user on browser page routes (redirects to /login)."""
    if auth is None:
        raise LoginRequiredError()
    return auth


def require_api_auth(
    auth: AuthContext | None = Depends(get_optional_auth),
) -> AuthContext:
    """Require an authenticated user on JSON API routes (returns 401)."""
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return auth


def require_admin_page(
    auth: AuthContext = Depends(require_page_auth),
) -> AuthContext:
    """Require an authenticated administrator on browser page routes."""
    if auth.user.role != UserRole.ADMINISTRATOR.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return auth


def require_admin_api(
    auth: AuthContext = Depends(require_api_auth),
) -> AuthContext:
    """Require an authenticated administrator on JSON API routes."""
    if auth.user.role != UserRole.ADMINISTRATOR.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges required.",
        )
    return auth


def assert_session_csrf(auth: AuthContext, submitted_token: str | None) -> None:
    """Verify the session-bound CSRF token on state-changing browser requests."""
    if not verify_csrf_token(auth.csrf_token, submitted_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token.",
        )
