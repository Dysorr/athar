from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session as DBSession

from app.models.case import Case, CaseMembership
from app.models.evidence import (
    CustodyEvent,
    CustodyTransfer,
    Evidence,
    TransferStatus,
    VerificationResult,
    VerificationStatus,
)
from app.models.user import User, UserRole


@dataclass(frozen=True)
class Pagination:
    page: int
    per_page: int
    total: int

    @property
    def total_pages(self) -> int:
        return max(1, (self.total + self.per_page - 1) // self.per_page)

    @property
    def has_prev(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.total_pages


def _accessible_case_ids_subquery(user: User):
    if user.role == UserRole.ADMINISTRATOR.value:
        return select(Case.id)
    return select(CaseMembership.case_id).where(CaseMembership.user_id == user.id)


def list_accessible_cases_paginated(
    db: DBSession,
    user: User,
    *,
    q: str = "",
    page: int = 1,
    per_page: int = 12,
) -> tuple[list[Case], Pagination]:
    """Return paginated accessible cases filtered by search query."""
    page = max(1, page)
    cleaned_q = q.strip()

    base = select(Case)
    if user.role != UserRole.ADMINISTRATOR.value:
        base = base.join(CaseMembership, CaseMembership.case_id == Case.id).where(
            CaseMembership.user_id == user.id
        )
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        base = base.where(
            or_(
                Case.case_number.ilike(pattern),
                Case.title.ilike(pattern),
                Case.description.ilike(pattern),
            )
        )

    total = int(db.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = list(
        db.scalars(
            base.order_by(Case.created_at.desc()).offset((page - 1) * per_page).limit(per_page)
        ).all()
    )
    return rows, Pagination(page=page, per_page=per_page, total=total)


def list_case_evidence_paginated(
    db: DBSession,
    case_id: str,
    *,
    q: str = "",
    page: int = 1,
    per_page: int = 12,
) -> tuple[list[tuple[Evidence, VerificationResult | None]], Pagination]:
    """Return paginated evidence items in a case paired with latest VerificationResult."""
    page = max(1, page)
    cleaned_q = q.strip()

    base = select(Evidence).where(Evidence.case_id == case_id)
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        base = base.where(
            or_(
                Evidence.evidence_number.ilike(pattern),
                Evidence.title.ilike(pattern),
                Evidence.sha256_hex.ilike(pattern),
                Evidence.current_custodian.ilike(pattern),
            )
        )

    total = int(db.scalar(select(func.count()).select_from(base.subquery())) or 0)
    items = list(
        db.scalars(
            base.order_by(Evidence.ingested_at.desc()).offset((page - 1) * per_page).limit(per_page)
        ).all()
    )
    paired: list[tuple[Evidence, VerificationResult | None]] = []
    for item in items:
        latest = db.scalar(
            select(VerificationResult)
            .where(VerificationResult.evidence_id == item.id)
            .order_by(VerificationResult.verified_at.desc())
            .limit(1)
        )
        paired.append((item, latest))
    return paired, Pagination(page=page, per_page=per_page, total=total)


def get_dashboard_summary(db: DBSession, user: User) -> dict[str, object]:
    """Compute real, permission-scoped dashboard counts, lists, and verification state chart data."""
    accessible_case_ids = _accessible_case_ids_subquery(user)

    cases = list(
        db.scalars(
            select(Case)
            .where(Case.id.in_(accessible_case_ids))
            .order_by(Case.created_at.desc())
        ).all()
    )
    case_map = {c.id: c for c in cases}

    evidence_rows = list(
        db.scalars(
            select(Evidence)
            .where(Evidence.case_id.in_(accessible_case_ids))
            .order_by(Evidence.ingested_at.desc())
        ).all()
    )
    evidence_map = {e.id: e for e in evidence_rows}

    state_counts = {
        "NEVER_VERIFIED": 0,
        VerificationStatus.MATCH.value: 0,
        VerificationStatus.MISMATCH.value: 0,
        VerificationStatus.MISSING.value: 0,
        VerificationStatus.ERROR.value: 0,
    }
    never_verified_items: list[tuple[Evidence, Case]] = []
    latest_failure_items: list[tuple[Evidence, Case, VerificationResult]] = []

    for ev in evidence_rows:
        latest_vr = db.scalar(
            select(VerificationResult)
            .where(VerificationResult.evidence_id == ev.id)
            .order_by(VerificationResult.verified_at.desc())
            .limit(1)
        )
        parent_case = case_map[ev.case_id]
        if latest_vr is None:
            state_counts["NEVER_VERIFIED"] += 1
            never_verified_items.append((ev, parent_case))
        else:
            if latest_vr.status in state_counts:
                state_counts[latest_vr.status] += 1
            if latest_vr.status in (
                VerificationStatus.MISMATCH.value,
                VerificationStatus.MISSING.value,
                VerificationStatus.ERROR.value,
            ):
                latest_failure_items.append((ev, parent_case, latest_vr))

    pending_transfers_raw = list(
        db.scalars(
            select(CustodyTransfer)
            .where(
                CustodyTransfer.case_id.in_(accessible_case_ids),
                CustodyTransfer.status == TransferStatus.PENDING.value,
            )
            .order_by(CustodyTransfer.requested_at.desc())
        ).all()
    )

    user_ids = {t.from_user_id for t in pending_transfers_raw} | {
        t.to_user_id for t in pending_transfers_raw
    }
    users_by_id = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()}
        if user_ids
        else {}
    )

    pending_transfers = [
        {
            "transfer": tr,
            "evidence": evidence_map.get(tr.evidence_id),
            "case": case_map.get(tr.case_id),
            "from_user": users_by_id.get(tr.from_user_id),
            "to_user": users_by_id.get(tr.to_user_id),
        }
        for tr in pending_transfers_raw
    ]

    recent_custody = list(
        db.scalars(
            select(CustodyEvent)
            .where(CustodyEvent.case_id.in_(accessible_case_ids))
            .order_by(CustodyEvent.occurred_at.desc())
            .limit(10)
        ).all()
    )
    recent_activity = [
        {
            "event": ev,
            "evidence": evidence_map.get(ev.evidence_id),
            "case": case_map.get(ev.case_id),
        }
        for ev in recent_custody
    ]

    max_chart_count = max(state_counts.values()) if state_counts else 0
    chart_bars = [
        {
            "key": "NEVER_VERIFIED",
            "label": "Never verified",
            "count": state_counts["NEVER_VERIFIED"],
            "color": "#C99B60",
            "width_px": int((state_counts["NEVER_VERIFIED"] / max_chart_count) * 320)
            if max_chart_count > 0
            else 0,
        },
        {
            "key": "MATCH",
            "label": "MATCH",
            "count": state_counts["MATCH"],
            "color": "#102C43",
            "width_px": int((state_counts["MATCH"] / max_chart_count) * 320)
            if max_chart_count > 0
            else 0,
        },
        {
            "key": "MISMATCH",
            "label": "MISMATCH",
            "count": state_counts["MISMATCH"],
            "color": "#A85C2B",
            "width_px": int((state_counts["MISMATCH"] / max_chart_count) * 320)
            if max_chart_count > 0
            else 0,
        },
        {
            "key": "MISSING",
            "label": "MISSING",
            "count": state_counts["MISSING"],
            "color": "#7F3B17",
            "width_px": int((state_counts["MISSING"] / max_chart_count) * 320)
            if max_chart_count > 0
            else 0,
        },
        {
            "key": "ERROR",
            "label": "ERROR",
            "count": state_counts["ERROR"],
            "color": "#4A5965",
            "width_px": int((state_counts["ERROR"] / max_chart_count) * 320)
            if max_chart_count > 0
            else 0,
        },
    ]

    return {
        "accessible_cases": cases[:6],
        "accessible_case_count": len(cases),
        "evidence_count": len(evidence_rows),
        "pending_transfers": pending_transfers,
        "pending_transfer_count": len(pending_transfers),
        "never_verified_items": never_verified_items[:8],
        "never_verified_count": state_counts["NEVER_VERIFIED"],
        "latest_failure_items": latest_failure_items[:8],
        "latest_failure_count": len(latest_failure_items),
        "recent_activity": recent_activity,
        "chart_bars": chart_bars,
        "state_counts": state_counts,
    }


def list_transfer_inbox(
    db: DBSession,
    user: User,
    *,
    page: int = 1,
    per_page: int = 15,
) -> dict[str, object]:
    """Return permission-scoped incoming, outgoing, and recent resolved custody transfers."""
    page = max(1, page)
    accessible_case_ids = _accessible_case_ids_subquery(user)

    pending_rows = list(
        db.scalars(
            select(CustodyTransfer)
            .where(
                CustodyTransfer.case_id.in_(accessible_case_ids),
                CustodyTransfer.status == TransferStatus.PENDING.value,
            )
            .order_by(CustodyTransfer.requested_at.desc())
        ).all()
    )

    resolved_base = select(CustodyTransfer).where(
        CustodyTransfer.case_id.in_(accessible_case_ids),
        CustodyTransfer.status != TransferStatus.PENDING.value,
    )
    resolved_total = int(db.scalar(select(func.count()).select_from(resolved_base.subquery())) or 0)
    resolved_rows = list(
        db.scalars(
            resolved_base.order_by(CustodyTransfer.resolved_at.desc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        ).all()
    )

    all_rows = pending_rows + resolved_rows
    case_ids = {t.case_id for t in all_rows}
    ev_ids = {t.evidence_id for t in all_rows}
    user_ids = {t.from_user_id for t in all_rows} | {t.to_user_id for t in all_rows}

    cases_map = (
        {c.id: c for c in db.scalars(select(Case).where(Case.id.in_(case_ids))).all()}
        if case_ids
        else {}
    )
    ev_map = (
        {e.id: e for e in db.scalars(select(Evidence).where(Evidence.id.in_(ev_ids))).all()}
        if ev_ids
        else {}
    )
    users_map = (
        {u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()}
        if user_ids
        else {}
    )

    def _hydrate(tr: CustodyTransfer) -> dict[str, object]:
        return {
            "transfer": tr,
            "case": cases_map.get(tr.case_id),
            "evidence": ev_map.get(tr.evidence_id),
            "from_user": users_map.get(tr.from_user_id),
            "to_user": users_map.get(tr.to_user_id),
        }

    hydrated_pending = [_hydrate(tr) for tr in pending_rows]
    return {
        "incoming": [item for item in hydrated_pending if item["transfer"].to_user_id == user.id],  # type: ignore[union-attr]
        "outgoing": [item for item in hydrated_pending if item["transfer"].from_user_id == user.id],  # type: ignore[union-attr]
        "other_pending": [
            item
            for item in hydrated_pending
            if item["transfer"].to_user_id != user.id  # type: ignore[union-attr]
            and item["transfer"].from_user_id != user.id  # type: ignore[union-attr]
        ],
        "resolved": [_hydrate(tr) for tr in resolved_rows],
        "pagination": Pagination(page=page, per_page=per_page, total=resolved_total),
    }


def list_verification_history_paginated(
    db: DBSession,
    user: User,
    *,
    q: str = "",
    status_filter: str = "",
    page: int = 1,
    per_page: int = 15,
) -> tuple[list[dict[str, object]], Pagination]:
    """Return permission-scoped verification history across accessible cases."""
    page = max(1, page)
    cleaned_q = q.strip()
    cleaned_status = status_filter.strip().upper()
    accessible_case_ids = _accessible_case_ids_subquery(user)

    base = (
        select(VerificationResult, Evidence, Case, User)
        .join(Evidence, VerificationResult.evidence_id == Evidence.id)
        .join(Case, VerificationResult.case_id == Case.id)
        .join(User, VerificationResult.verified_by_id == User.id)
        .where(VerificationResult.case_id.in_(accessible_case_ids))
    )
    if cleaned_status in ("MATCH", "MISMATCH", "MISSING", "ERROR"):
        base = base.where(VerificationResult.status == cleaned_status)
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        base = base.where(
            or_(
                Case.case_number.ilike(pattern),
                Evidence.evidence_number.ilike(pattern),
                Evidence.title.ilike(pattern),
                User.username.ilike(pattern),
                VerificationResult.notes.ilike(pattern),
            )
        )

    total = int(db.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = db.execute(
        base.order_by(VerificationResult.verified_at.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
    ).all()
    items = [
        {"verification": vr, "evidence": ev, "case": case, "operator": operator}
        for vr, ev, case, operator in rows
    ]
    return items, Pagination(page=page, per_page=per_page, total=total)


def list_reportable_evidence_paginated(
    db: DBSession,
    user: User,
    *,
    q: str = "",
    page: int = 1,
    per_page: int = 15,
) -> tuple[list[dict[str, object]], Pagination]:
    """Return permission-scoped evidence items for the Reports & Exports page."""
    page = max(1, page)
    cleaned_q = q.strip()
    accessible_case_ids = _accessible_case_ids_subquery(user)

    base = (
        select(Evidence, Case)
        .join(Case, Evidence.case_id == Case.id)
        .where(Evidence.case_id.in_(accessible_case_ids))
    )
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        base = base.where(
            or_(
                Case.case_number.ilike(pattern),
                Evidence.evidence_number.ilike(pattern),
                Evidence.title.ilike(pattern),
                Evidence.sha256_hex.ilike(pattern),
            )
        )

    total = int(db.scalar(select(func.count()).select_from(base.subquery())) or 0)
    rows = db.execute(
        base.order_by(Evidence.ingested_at.desc()).offset((page - 1) * per_page).limit(per_page)
    ).all()
    results: list[dict[str, object]] = []
    for ev, case in rows:
        latest_vr = db.scalar(
            select(VerificationResult)
            .where(VerificationResult.evidence_id == ev.id)
            .order_by(VerificationResult.verified_at.desc())
            .limit(1)
        )
        results.append({"evidence": ev, "case": case, "latest_verification": latest_vr})
    return results, Pagination(page=page, per_page=per_page, total=total)


def list_users_paginated(
    db: DBSession,
    *,
    q: str = "",
    page: int = 1,
    per_page: int = 15,
) -> tuple[list[User], Pagination]:
    """Return paginated local accounts filtered by search query."""
    page = max(1, page)
    cleaned_q = q.strip()
    base = select(User)
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        base = base.where(
            or_(
                User.username.ilike(pattern),
                User.full_name.ilike(pattern),
                User.email.ilike(pattern),
                User.role.ilike(pattern),
            )
        )
    total = int(db.scalar(select(func.count()).select_from(base.subquery())) or 0)
    users = list(
        db.scalars(
            base.order_by(User.created_at.asc()).offset((page - 1) * per_page).limit(per_page)
        ).all()
    )
    return users, Pagination(page=page, per_page=per_page, total=total)
