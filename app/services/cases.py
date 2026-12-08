from __future__ import annotations

from sqlalchemy import or_, select
from sqlalchemy.orm import Session as DBSession

from app.models.case import Case, CaseMembership, CaseStatus
from app.models.evidence import CustodyTransfer, Evidence, TransferStatus
from app.models.user import User
from app.services.audit import record_audit_event


class CaseServiceError(Exception):
    """Raised when a case creation or membership assignment fails validation."""


def create_case(
    db: DBSession,
    *,
    case_number: str,
    title: str,
    description: str,
    actor: User,
    ip_address: str | None = None,
) -> Case:
    """Create a new case record owned by an administrator."""
    cleaned_number = case_number.strip()
    cleaned_title = title.strip()
    cleaned_description = description.strip()

    if not cleaned_number or len(cleaned_number) > 64:
        raise CaseServiceError("Case number must be between 1 and 64 characters.")
    if not cleaned_title or len(cleaned_title) > 200:
        raise CaseServiceError("Case title must be between 1 and 200 characters.")

    if db.scalar(select(Case.id).where(Case.case_number == cleaned_number)) is not None:
        raise CaseServiceError(f"Case number '{cleaned_number}' already exists.")

    case = Case(
        case_number=cleaned_number,
        title=cleaned_title,
        description=cleaned_description,
        status=CaseStatus.OPEN.value,
        created_by_id=actor.id,
    )
    db.add(case)
    db.flush()

    record_audit_event(
        db,
        event_type="case.created",
        actor_id=actor.id,
        target_type="case",
        target_id=case.id,
        ip_address=ip_address,
        detail=f"Created case '{case.case_number}'.",
    )
    db.commit()
    db.refresh(case)
    return case


def list_case_members(db: DBSession, case_id: str) -> list[tuple[CaseMembership, User]]:
    """Return case memberships paired with their user records."""
    rows = db.execute(
        select(CaseMembership, User)
        .join(User, CaseMembership.user_id == User.id)
        .where(CaseMembership.case_id == case_id)
        .order_by(User.username.asc())
    ).all()
    return [(membership, user) for membership, user in rows]


def assign_case_member(
    db: DBSession,
    *,
    case_id: str,
    user_id: str,
    actor: User,
    ip_address: str | None = None,
) -> CaseMembership:
    """Assign an active user to a case."""
    case = db.scalar(select(Case).where(Case.id == case_id))
    if case is None:
        raise CaseServiceError("Case not found.")

    user = db.scalar(select(User).where(User.id == user_id))
    if user is None or not user.is_active:
        raise CaseServiceError("Selected account is not available for assignment.")

    existing = db.scalar(
        select(CaseMembership).where(
            CaseMembership.case_id == case.id,
            CaseMembership.user_id == user.id,
        )
    )
    if existing is not None:
        return existing

    membership = CaseMembership(
        case_id=case.id,
        user_id=user.id,
        assigned_by_id=actor.id,
    )
    db.add(membership)
    db.flush()

    record_audit_event(
        db,
        event_type="case.member_assigned",
        actor_id=actor.id,
        target_type="case",
        target_id=case.id,
        ip_address=ip_address,
        detail=f"Assigned '{user.username}' to case '{case.case_number}'.",
    )
    db.commit()
    db.refresh(membership)
    return membership


def remove_case_member(
    db: DBSession,
    *,
    case_id: str,
    user_id: str,
    actor: User,
    ip_address: str | None = None,
) -> None:
    """Remove a user's assignment from a case."""
    membership = db.scalar(
        select(CaseMembership).where(
            CaseMembership.case_id == case_id,
            CaseMembership.user_id == user_id,
        )
    )
    if membership is None:
        return

    held_in_case = len(
        db.scalars(
            select(Evidence.id).where(
                Evidence.case_id == case_id,
                Evidence.current_custodian_id == user_id,
            )
        ).all()
    )
    if held_in_case > 0:
        raise CaseServiceError(
            f"Cannot remove investigator from this case while they hold custody of "
            f"{held_in_case} evidence item(s). Transfer custody or record an explicit "
            f"administrator override first."
        )

    pending_in_case = len(
        db.scalars(
            select(CustodyTransfer.id).where(
                CustodyTransfer.case_id == case_id,
                CustodyTransfer.status == TransferStatus.PENDING.value,
                or_(
                    CustodyTransfer.from_user_id == user_id,
                    CustodyTransfer.to_user_id == user_id,
                ),
            )
        ).all()
    )
    if pending_in_case > 0:
        raise CaseServiceError(
            "Cannot remove investigator from this case while they have a pending custody "
            "transfer. Resolve the pending transfer first."
        )

    db.delete(membership)
    record_audit_event(
        db,
        event_type="case.member_removed",
        actor_id=actor.id,
        target_type="case",
        target_id=case_id,
        ip_address=ip_address,
        detail=f"Removed user '{user_id}' from case '{case_id}'.",
    )
    db.commit()
