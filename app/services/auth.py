from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session as DBSession

from app.config import Settings
from app.models.base import utc_now
from app.models.user import LoginThrottle, Session, User
from app.services.audit import record_audit_event
from app.services.security import (
    generate_opaque_token,
    hash_password,
    hash_token,
    password_needs_rehash,
    verify_dummy_password,
    verify_password,
)


class AuthenticationError(Exception):
    """Raised when login credentials are invalid or the account is disabled."""


class LoginThrottledError(Exception):
    """Raised when persistent login throttling blocks a login attempt."""

    def __init__(self, locked_until: datetime) -> None:
        super().__init__("Too many failed login attempts. Please try again later.")
        self.locked_until = locked_until


@dataclass(frozen=True)
class LoginResult:
    user: User
    session: Session
    raw_token: str


def _throttle_scopes(normalized_username: str, ip_address: str | None) -> list[str]:
    scopes = [f"user:{normalized_username}"]
    if ip_address:
        scopes.append(f"ip:{ip_address}")
    return scopes


def _check_throttled(db: DBSession, scopes: list[str], now: datetime) -> datetime | None:
    rows = db.scalars(select(LoginThrottle).where(LoginThrottle.scope_key.in_(scopes))).all()
    active_locks = [
        row.locked_until
        for row in rows
        if row.locked_until is not None and row.locked_until > now
    ]
    return max(active_locks) if active_locks else None


def _record_failed_attempt(
    db: DBSession,
    settings: Settings,
    scopes: list[str],
    now: datetime,
) -> datetime | None:
    window = timedelta(minutes=settings.login_window_minutes)
    lockout = timedelta(minutes=settings.login_lockout_minutes)
    locked_until_result: datetime | None = None

    for scope_key in scopes:
        row = db.scalar(select(LoginThrottle).where(LoginThrottle.scope_key == scope_key))
        if row is None:
            row = LoginThrottle(
                scope_key=scope_key,
                failed_attempts=1,
                window_started_at=now,
                locked_until=None,
                updated_at=now,
            )
            db.add(row)
        else:
            if row.window_started_at + window <= now:
                row.failed_attempts = 1
                row.window_started_at = now
                row.locked_until = None
            else:
                row.failed_attempts += 1
            row.updated_at = now

        if row.failed_attempts >= settings.login_max_attempts:
            row.locked_until = now + lockout
            if locked_until_result is None or row.locked_until > locked_until_result:
                locked_until_result = row.locked_until

    return locked_until_result


def _clear_user_throttle(db: DBSession, normalized_username: str) -> None:
    row = db.scalar(
        select(LoginThrottle).where(LoginThrottle.scope_key == f"user:{normalized_username}")
    )
    if row is not None:
        db.delete(row)


def authenticate_user(
    db: DBSession,
    settings: Settings,
    *,
    username: str,
    password: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> LoginResult:
    """Authenticate a local account with persistent throttling and Argon2id verification."""
    now = utc_now()
    normalized = username.strip().lower()
    if not normalized or not password:
        raise AuthenticationError("Invalid username or password.")

    scopes = _throttle_scopes(normalized, ip_address)
    locked_until = _check_throttled(db, scopes, now)
    if locked_until is not None:
        record_audit_event(
            db,
            event_type="auth.login.throttled",
            target_type="user",
            ip_address=ip_address,
            detail=f"Throttled login attempt for username '{normalized}'.",
        )
        db.commit()
        raise LoginThrottledError(locked_until=locked_until)

    user = db.scalar(select(User).where(User.username == normalized))
    if user is None or not user.is_active:
        verify_dummy_password(password)
        _record_failed_attempt(db, settings, scopes, now)
        record_audit_event(
            db,
            event_type="auth.login.failed",
            actor_id=user.id if user is not None else None,
            target_type="user",
            target_id=user.id if user is not None else None,
            ip_address=ip_address,
            detail="Failed login attempt (unknown or disabled account).",
        )
        db.commit()
        raise AuthenticationError("Invalid username or password.")

    if not verify_password(user.password_hash, password):
        _record_failed_attempt(db, settings, scopes, now)
        record_audit_event(
            db,
            event_type="auth.login.failed",
            actor_id=user.id,
            target_type="user",
            target_id=user.id,
            ip_address=ip_address,
            detail="Failed login attempt (invalid credentials).",
        )
        db.commit()
        raise AuthenticationError("Invalid username or password.")

    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    _clear_user_throttle(db, normalized)

    raw_token = generate_opaque_token()
    session = Session(
        user_id=user.id,
        token_hash=hash_token(raw_token),
        created_at=now,
        expires_at=now + timedelta(hours=settings.session_ttl_hours),
        last_seen_at=now,
        ip_address=ip_address,
        user_agent=(user_agent[:255] if user_agent else None),
    )
    db.add(session)
    db.flush()

    record_audit_event(
        db,
        event_type="auth.login.succeeded",
        actor_id=user.id,
        target_type="session",
        target_id=session.id,
        ip_address=ip_address,
        detail="Authenticated local session created.",
    )
    db.commit()
    db.refresh(session)
    db.refresh(user)
    return LoginResult(user=user, session=session, raw_token=raw_token)


def resolve_active_session(db: DBSession, raw_token: str | None) -> tuple[User, Session] | None:
    """Resolve an active, non-revoked, non-expired session without mutating DB state."""
    if not raw_token:
        return None
    token_digest = hash_token(raw_token)
    now = utc_now()
    row = db.execute(
        select(Session, User)
        .join(User, Session.user_id == User.id)
        .where(
            Session.token_hash == token_digest,
            Session.revoked_at.is_(None),
            Session.expires_at > now,
            User.is_active.is_(True),
        )
    ).first()
    if row is None:
        return None
    session_obj, user_obj = row
    return user_obj, session_obj


def revoke_session(
    db: DBSession,
    session: Session,
    *,
    actor_id: str,
    ip_address: str | None = None,
) -> None:
    """Revoke an active session on logout."""
    session.revoked_at = utc_now()
    record_audit_event(
        db,
        event_type="auth.logout",
        actor_id=actor_id,
        target_type="session",
        target_id=session.id,
        ip_address=ip_address,
        detail="Session revoked by user logout.",
    )
    db.commit()


def revoke_all_user_sessions(db: DBSession, user_id: str) -> None:
    """Revoke every active session belonging to a user (e.g., when disabled)."""
    now = utc_now()
    db.execute(
        update(Session)
        .where(Session.user_id == user_id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
