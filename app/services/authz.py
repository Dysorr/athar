from __future__ import annotations

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.models.case import Case, CaseMembership
from app.models.evidence import Evidence
from app.models.user import User, UserRole


def list_accessible_cases(db: DBSession, user: User) -> list[Case]:
    """Return all cases for administrators, or only assigned cases for investigators."""
    if user.role == UserRole.ADMINISTRATOR.value:
        return list(db.scalars(select(Case).order_by(Case.created_at.desc())).all())

    return list(
        db.scalars(
            select(Case)
            .join(CaseMembership, CaseMembership.case_id == Case.id)
            .where(CaseMembership.user_id == user.id)
            .order_by(Case.created_at.desc())
        ).all()
    )


def user_can_access_case(db: DBSession, user: User, case_id: str) -> bool:
    """Return True if the user is authorized to access the given case."""
    if user.role == UserRole.ADMINISTRATOR.value:
        return db.scalar(select(Case.id).where(Case.id == case_id)) is not None

    return (
        db.scalar(
            select(CaseMembership.id).where(
                CaseMembership.case_id == case_id,
                CaseMembership.user_id == user.id,
            )
        )
        is not None
    )


def get_authorized_case(db: DBSession, user: User, case_id: str) -> Case:
    """Fetch a case if accessible to the user; otherwise raise 404 to avoid existence disclosure."""
    if user.role == UserRole.ADMINISTRATOR.value:
        case = db.scalar(select(Case).where(Case.id == case_id))
    else:
        case = db.scalar(
            select(Case)
            .join(CaseMembership, CaseMembership.case_id == Case.id)
            .where(Case.id == case_id, CaseMembership.user_id == user.id)
        )

    if case is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Case not found.")
    return case


def get_authorized_evidence(db: DBSession, user: User, evidence_id: str) -> Evidence:
    """Fetch evidence if its parent case is accessible; otherwise raise 404."""
    if user.role == UserRole.ADMINISTRATOR.value:
        evidence = db.scalar(select(Evidence).where(Evidence.id == evidence_id))
    else:
        evidence = db.scalar(
            select(Evidence)
            .join(CaseMembership, CaseMembership.case_id == Evidence.case_id)
            .where(Evidence.id == evidence_id, CaseMembership.user_id == user.id)
        )

    if evidence is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")
    return evidence


def get_authorized_evidence_in_case(
    db: DBSession,
    user: User,
    case_id: str,
    evidence_id: str,
) -> Evidence:
    """Fetch evidence within a specific authorized case; otherwise raise 404."""
    get_authorized_case(db, user, case_id)
    evidence = db.scalar(
        select(Evidence).where(Evidence.id == evidence_id, Evidence.case_id == case_id)
    )
    if evidence is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Evidence not found.")
    return evidence
