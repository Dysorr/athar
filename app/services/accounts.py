from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DBSession

from app.models.base import utc_now
from app.models.evidence import CustodyTransfer, Evidence, TransferStatus
from app.models.user import User, UserRole
from app.services.audit import record_audit_event
from app.services.auth import revoke_all_user_sessions
from app.services.security import hash_password, normalize_username, validate_password_policy


class AccountError(Exception):
    """Raised when an account management operation violates validation or policy rules."""


def list_users(db: DBSession) -> list[User]:
    """Return all local accounts ordered by creation date."""
    return list(db.scalars(select(User).order_by(User.created_at.asc())).all())


def list_active_investigators(db: DBSession) -> list[User]:
    """Return active investigator accounts for case assignment selection."""
    return list(
        db.scalars(
            select(User)
            .where(User.role == UserRole.INVESTIGATOR.value, User.is_active.is_(True))
            .order_by(User.username.asc())
        ).all()
    )


def create_user(
    db: DBSession,
    *,
    username: str,
    full_name: str,
    role: str,
    password: str,
    email: str | None = None,
    actor_id: str | None = None,
    ip_address: str | None = None,
) -> User:
    """Create a validated local account with an Argon2id password hash."""
    try:
        normalized_username = normalize_username(username)
    except ValueError as exc:
        raise AccountError(str(exc)) from exc

    cleaned_name = full_name.strip()
    if not cleaned_name or len(cleaned_name) > 120:
        raise AccountError("Full name must be between 1 and 120 characters.")

    if role not in (UserRole.ADMINISTRATOR.value, UserRole.INVESTIGATOR.value):
        raise AccountError("Role must be 'administrator' or 'investigator'.")

    try:
        validate_password_policy(password)
    except ValueError as exc:
        raise AccountError(str(exc)) from exc

    cleaned_email: str | None = email.strip().lower() if email and email.strip() else None
    if cleaned_email is not None and "@" not in cleaned_email:
        raise AccountError("Email address must contain '@'.")

    if db.scalar(select(User.id).where(User.username == normalized_username)) is not None:
        raise AccountError(f"Account '{normalized_username}' already exists.")

    if cleaned_email is not None:
        if db.scalar(select(User.id).where(User.email == cleaned_email)) is not None:
            raise AccountError("An account with that email address already exists.")

    user = User(
        username=normalized_username,
        full_name=cleaned_name,
        email=cleaned_email,
        role=role,
        password_hash=hash_password(password),
        is_active=True,
    )
    db.add(user)
    db.flush()

    record_audit_event(
        db,
        event_type="account.created",
        actor_id=actor_id,
        target_type="user",
        target_id=user.id,
        ip_address=ip_address,
        detail=f"Created local account '{user.username}' with role '{user.role}'.",
    )
    db.commit()
    db.refresh(user)
    return user


def disable_user(
    db: DBSession,
    *,
    target_user_id: str,
    actor: User,
    ip_address: str | None = None,
) -> User:
    """Disable an account without deleting historical identity records, revoking active sessions."""
    user = db.scalar(select(User).where(User.id == target_user_id))
    if user is None:
        raise AccountError("Account not found.")
    if user.id == actor.id:
        raise AccountError("Administrators cannot disable their own active account.")

    held_evidence_count = len(
        db.scalars(select(Evidence.id).where(Evidence.current_custodian_id == user.id)).all()
    )
    if held_evidence_count > 0:
        raise AccountError(
            f"Cannot disable '{user.username}' while they hold lab-recorded custody of "
            f"{held_evidence_count} evidence item(s). Resolve custody via transfer or explicit "
            f"administrator override first."
        )

    pending_transfers = len(
        db.scalars(
            select(CustodyTransfer.id).where(
                CustodyTransfer.status == TransferStatus.PENDING.value,
                or_(
                    CustodyTransfer.from_user_id == user.id,
                    CustodyTransfer.to_user_id == user.id,
                ),
            )
        ).all()
    )
    if pending_transfers > 0:
        raise AccountError(
            f"Cannot disable '{user.username}' while they are involved in {pending_transfers} "
            f"pending custody transfer(s). Resolve pending transfers first."
        )

    if user.is_active:
        user.is_active = False
        user.disabled_at = utc_now()
        revoke_all_user_sessions(db, user.id)
        record_audit_event(
            db,
            event_type="account.disabled",
            actor_id=actor.id,
            target_type="user",
            target_id=user.id,
            ip_address=ip_address,
            detail=f"Disabled account '{user.username}' and revoked active sessions.",
        )
        db.commit()
        db.refresh(user)
    return user


def enable_user(
    db: DBSession,
    *,
    target_user_id: str,
    actor: User,
    ip_address: str | None = None,
) -> User:
    """Re-enable a previously disabled account."""
    user = db.scalar(select(User).where(User.id == target_user_id))
    if user is None:
        raise AccountError("Account not found.")

    if not user.is_active:
        user.is_active = True
        user.disabled_at = None
        record_audit_event(
            db,
            event_type="account.enabled",
            actor_id=actor.id,
            target_type="user",
            target_id=user.id,
            ip_address=ip_address,
            detail=f"Re-enabled account '{user.username}'.",
        )
        db.commit()
        db.refresh(user)
    return user
