from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as DBSession

from app.models.base import new_uuid, utc_now
from app.models.case import CaseMembership
from app.models.evidence import (
    CustodyAction,
    CustodyEvent,
    CustodyTransfer,
    Evidence,
    TransferStatus,
)
from app.models.user import User, UserRole
from app.services.audit import record_audit_event
from app.services.custody_chain import (
    CUSTODY_CHAIN_SCHEMA_VERSION,
    GENESIS_PREV_HASH,
    ChainVerificationReport,
    build_canonical_event_payload,
    build_checkpoint_document,
    compute_custody_event_hash,
    format_canonical_utc,
    verify_custody_chain,
)


class CustodyError(Exception):
    """Base error for custody workflow violations."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class CustodyForbiddenError(CustodyError):
    """Raised when the acting user is not permitted to perform a custody action."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=403)


class CustodyConflictError(CustodyError):
    """Raised on stale versions, simultaneous/double acceptance, or duplicate pending transfers."""

    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409)


def serialize_custody_event(event: CustodyEvent) -> dict[str, Any]:
    """Serialize a CustodyEvent ORM row into its canonical hash-verifiable dict."""
    return {
        "schema_version": event.schema_version,
        "evidence_id": event.evidence_id,
        "case_id": event.case_id,
        "event_id": event.id,
        "sequence_number": event.sequence_number,
        "action": event.action,
        "actor_id": event.actor_id,
        "actor_username": event.actor_username,
        "from_custodian_id": event.from_custodian_id,
        "from_custodian": event.from_custodian,
        "to_custodian_id": event.to_custodian_id,
        "to_custodian": event.to_custodian,
        "transfer_id": event.transfer_id,
        "amends_event_id": event.amends_event_id,
        "location": event.location,
        "reason": event.reason,
        "notes": event.notes,
        "occurred_at_utc": event.occurred_at_iso,
        "prev_event_hash": event.prev_event_hash,
        "event_hash": event.event_hash,
    }


def append_custody_event_in_tx(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    action: str,
    from_custodian_id: str | None = None,
    from_custodian: str | None = None,
    to_custodian_id: str | None = None,
    to_custodian: str | None = None,
    transfer_id: str | None = None,
    amends_event_id: str | None = None,
    location: str | None = None,
    reason: str = "",
    notes: str = "",
    occurred_at: datetime | None = None,
    new_current_custodian_id: str | None = None,
    new_current_custodian_name: str | None = None,
    update_custodian: bool = False,
) -> CustodyEvent:
    """Atomically append a hash-chained CustodyEvent and advance Evidence head/version.

    Must be called inside an active database transaction. Uses an optimistic version check
    on Evidence.custody_version to prevent concurrent head-hash races.
    """
    expected_version = evidence.custody_version
    next_seq = evidence.chain_event_count + 1
    prev_hash = GENESIS_PREV_HASH if next_seq == 1 else evidence.chain_head_hash

    event_id = new_uuid()
    ts = occurred_at or utc_now()
    ts_iso = format_canonical_utc(ts)

    payload = build_canonical_event_payload(
        schema_version=CUSTODY_CHAIN_SCHEMA_VERSION,
        evidence_id=evidence.id,
        case_id=evidence.case_id,
        event_id=event_id,
        sequence_number=next_seq,
        action=action,
        actor_id=actor.id,
        actor_username=actor.username,
        from_custodian_id=from_custodian_id,
        from_custodian=from_custodian,
        to_custodian_id=to_custodian_id,
        to_custodian=to_custodian,
        transfer_id=transfer_id,
        amends_event_id=amends_event_id,
        location=location,
        reason=reason,
        notes=notes,
        occurred_at_utc=ts_iso,
        prev_event_hash=prev_hash,
    )
    event_hash = compute_custody_event_hash(payload)

    update_values: dict[str, Any] = {
        "custody_version": expected_version + 1,
        "chain_event_count": next_seq,
        "chain_head_hash": event_hash,
    }
    if update_custodian:
        update_values["current_custodian_id"] = new_current_custodian_id
        if new_current_custodian_name is not None:
            update_values["current_custodian"] = new_current_custodian_name

    result = db.execute(
        update(Evidence)
        .where(Evidence.id == evidence.id, Evidence.custody_version == expected_version)
        .values(**update_values)
    )
    if result.rowcount != 1:
        raise CustodyConflictError(
            "Custody state changed concurrently. Reload the evidence record and try again."
        )

    event = CustodyEvent(
        id=event_id,
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        sequence_number=next_seq,
        schema_version=CUSTODY_CHAIN_SCHEMA_VERSION,
        action=action,
        actor_id=actor.id,
        actor_username=actor.username,
        from_custodian_id=from_custodian_id,
        from_custodian=from_custodian,
        to_custodian_id=to_custodian_id,
        to_custodian=to_custodian,
        transfer_id=transfer_id,
        amends_event_id=amends_event_id,
        location=location,
        reason=reason,
        notes=notes,
        occurred_at=ts,
        occurred_at_iso=ts_iso,
        prev_event_hash=prev_hash,
        event_hash=event_hash,
    )
    db.add(event)
    db.flush()

    evidence.custody_version = expected_version + 1
    evidence.chain_event_count = next_seq
    evidence.chain_head_hash = event_hash
    if update_custodian:
        evidence.current_custodian_id = new_current_custodian_id
        if new_current_custodian_name is not None:
            evidence.current_custodian = new_current_custodian_name

    return event


def get_pending_transfer(db: DBSession, evidence_id: str) -> CustodyTransfer | None:
    """Return the active pending transfer for an evidence item, if one exists."""
    return db.scalar(
        select(CustodyTransfer).where(
            CustodyTransfer.evidence_id == evidence_id,
            CustodyTransfer.status == TransferStatus.PENDING.value,
        )
    )


def list_custody_events(db: DBSession, evidence_id: str) -> list[CustodyEvent]:
    """Return all custody events for an evidence item in ascending sequence order."""
    return list(
        db.scalars(
            select(CustodyEvent)
            .where(CustodyEvent.evidence_id == evidence_id)
            .order_by(CustodyEvent.sequence_number.asc())
        ).all()
    )


def list_eligible_transfer_recipients(
    db: DBSession,
    *,
    case_id: str,
    exclude_user_id: str | None,
) -> list[User]:
    """Return active investigators assigned to the same case, excluding the current custodian."""
    query = (
        select(User)
        .join(CaseMembership, CaseMembership.user_id == User.id)
        .where(
            CaseMembership.case_id == case_id,
            User.is_active.is_(True),
            User.role == UserRole.INVESTIGATOR.value,
        )
        .order_by(User.username.asc())
    )
    if exclude_user_id:
        query = query.where(User.id != exclude_user_id)
    return list(db.scalars(query).all())


def list_eligible_override_custodians(db: DBSession, *, case_id: str) -> list[User]:
    """Return active administrators and active case-assigned investigators for admin override."""
    assigned_ids = set(
        db.scalars(select(CaseMembership.user_id).where(CaseMembership.case_id == case_id)).all()
    )
    all_active = list(
        db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.username.asc())).all()
    )
    return [
        u
        for u in all_active
        if u.role == UserRole.ADMINISTRATOR.value or u.id in assigned_ids
    ]


def request_custody_transfer(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    to_user_id: str,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyTransfer:
    """Create a pending custody transfer request from the current custodian to an assigned investigator."""
    if evidence.current_custodian_id != actor.id:
        raise CustodyForbiddenError(
            "Only the current lab-recorded custodian may request a custody transfer."
        )

    cleaned_to_id = to_user_id.strip()
    if not cleaned_to_id:
        raise CustodyError("A recipient investigator must be selected.")
    if cleaned_to_id == actor.id:
        raise CustodyError("Cannot transfer custody to yourself.")

    recipient = db.get(User, cleaned_to_id)
    if (
        recipient is None
        or not recipient.is_active
        or recipient.role != UserRole.INVESTIGATOR.value
    ):
        raise CustodyError(
            "Recipient must be an active investigator account assigned to this case."
        )

    is_member = (
        db.scalar(
            select(CaseMembership.id).where(
                CaseMembership.case_id == evidence.case_id,
                CaseMembership.user_id == recipient.id,
            )
        )
        is not None
    )
    if not is_member:
        raise CustodyError("Recipient investigator is not assigned to this case.")

    if get_pending_transfer(db, evidence.id) is not None:
        raise CustodyConflictError(
            "A pending custody transfer already exists for this evidence item."
        )

    cleaned_notes = notes.strip()
    transfer = CustodyTransfer(
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        from_user_id=actor.id,
        to_user_id=recipient.id,
        status=TransferStatus.PENDING.value,
        version=1,
        request_notes=cleaned_notes,
        response_notes="",
    )
    try:
        db.add(transfer)
        db.flush()

        append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.TRANSFER_REQUESTED.value,
            from_custodian_id=actor.id,
            from_custodian=actor.full_name,
            to_custodian_id=recipient.id,
            to_custodian=recipient.full_name,
            transfer_id=transfer.id,
            notes=cleaned_notes,
            update_custodian=False,
        )
        record_audit_event(
            db,
            event_type="custody.transfer_requested",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=(
                f"Requested transfer {transfer.id} from '{actor.username}' "
                f"to '{recipient.username}'."
            ),
        )
        db.commit()
        db.refresh(transfer)
        return transfer
    except IntegrityError as exc:
        db.rollback()
        raise CustodyConflictError(
            "A pending custody transfer already exists for this evidence item."
        ) from exc
    except CustodyError:
        db.rollback()
        raise


def accept_custody_transfer(
    db: DBSession,
    *,
    evidence: Evidence,
    transfer_id: str,
    actor: User,
    expected_version: int,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyTransfer:
    """Atomically accept a pending transfer, updating current custodian and appending the event."""
    transfer = db.scalar(
        select(CustodyTransfer).where(
            CustodyTransfer.id == transfer_id,
            CustodyTransfer.evidence_id == evidence.id,
        )
    )
    if transfer is None:
        raise CustodyError("Custody transfer request not found.", status_code=404)
    if transfer.to_user_id != actor.id:
        raise CustodyForbiddenError(
            "Only the designated recipient may accept this custody transfer."
        )
    if not actor.is_active:
        raise CustodyForbiddenError("Disabled accounts cannot accept custody transfers.")

    if actor.role != UserRole.ADMINISTRATOR.value:
        still_assigned = (
            db.scalar(
                select(CaseMembership.id).where(
                    CaseMembership.case_id == evidence.case_id,
                    CaseMembership.user_id == actor.id,
                )
            )
            is not None
        )
        if not still_assigned:
            raise CustodyForbiddenError("You are no longer assigned to this case.")

    cleaned_notes = notes.strip()
    resolved_at = utc_now()
    try:
        res = db.execute(
            update(CustodyTransfer)
            .where(
                CustodyTransfer.id == transfer.id,
                CustodyTransfer.evidence_id == evidence.id,
                CustodyTransfer.status == TransferStatus.PENDING.value,
                CustodyTransfer.version == expected_version,
            )
            .values(
                status=TransferStatus.ACCEPTED.value,
                version=expected_version + 1,
                response_notes=cleaned_notes,
                resolved_at=resolved_at,
                resolved_by_id=actor.id,
            )
        )
        if res.rowcount != 1:
            raise CustodyConflictError(
                "This transfer request is no longer pending or was already processed."
            )

        from_user = db.get(User, transfer.from_user_id)
        from_name = from_user.full_name if from_user is not None else evidence.current_custodian

        append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.TRANSFER_ACCEPTED.value,
            from_custodian_id=transfer.from_user_id,
            from_custodian=from_name,
            to_custodian_id=actor.id,
            to_custodian=actor.full_name,
            transfer_id=transfer.id,
            notes=cleaned_notes,
            occurred_at=resolved_at,
            new_current_custodian_id=actor.id,
            new_current_custodian_name=actor.full_name,
            update_custodian=True,
        )
        record_audit_event(
            db,
            event_type="custody.transfer_accepted",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=f"Accepted transfer {transfer.id}; lab custodian is now '{actor.username}'.",
        )
        db.commit()
        db.refresh(transfer)
        return transfer
    except CustodyError:
        db.rollback()
        raise


def decline_custody_transfer(
    db: DBSession,
    *,
    evidence: Evidence,
    transfer_id: str,
    actor: User,
    expected_version: int,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyTransfer:
    """Decline a pending transfer without changing the current custodian."""
    transfer = db.scalar(
        select(CustodyTransfer).where(
            CustodyTransfer.id == transfer_id,
            CustodyTransfer.evidence_id == evidence.id,
        )
    )
    if transfer is None:
        raise CustodyError("Custody transfer request not found.", status_code=404)
    if transfer.to_user_id != actor.id:
        raise CustodyForbiddenError(
            "Only the designated recipient may decline this custody transfer."
        )

    cleaned_notes = notes.strip()
    resolved_at = utc_now()
    try:
        res = db.execute(
            update(CustodyTransfer)
            .where(
                CustodyTransfer.id == transfer.id,
                CustodyTransfer.evidence_id == evidence.id,
                CustodyTransfer.status == TransferStatus.PENDING.value,
                CustodyTransfer.version == expected_version,
            )
            .values(
                status=TransferStatus.DECLINED.value,
                version=expected_version + 1,
                response_notes=cleaned_notes,
                resolved_at=resolved_at,
                resolved_by_id=actor.id,
            )
        )
        if res.rowcount != 1:
            raise CustodyConflictError(
                "This transfer request is no longer pending or was already processed."
            )

        from_user = db.get(User, transfer.from_user_id)
        from_name = from_user.full_name if from_user is not None else evidence.current_custodian

        append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.TRANSFER_DECLINED.value,
            from_custodian_id=transfer.from_user_id,
            from_custodian=from_name,
            to_custodian_id=actor.id,
            to_custodian=actor.full_name,
            transfer_id=transfer.id,
            notes=cleaned_notes,
            occurred_at=resolved_at,
            update_custodian=False,
        )
        record_audit_event(
            db,
            event_type="custody.transfer_declined",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=f"Declined transfer {transfer.id}; custodian remains unchanged.",
        )
        db.commit()
        db.refresh(transfer)
        return transfer
    except CustodyError:
        db.rollback()
        raise


def cancel_custody_transfer(
    db: DBSession,
    *,
    evidence: Evidence,
    transfer_id: str,
    actor: User,
    expected_version: int,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyTransfer:
    """Cancel a pending transfer request (requester only)."""
    transfer = db.scalar(
        select(CustodyTransfer).where(
            CustodyTransfer.id == transfer_id,
            CustodyTransfer.evidence_id == evidence.id,
        )
    )
    if transfer is None:
        raise CustodyError("Custody transfer request not found.", status_code=404)
    if transfer.from_user_id != actor.id:
        raise CustodyForbiddenError(
            "Only the requester who initiated this transfer may cancel it."
        )

    cleaned_notes = notes.strip()
    resolved_at = utc_now()
    try:
        res = db.execute(
            update(CustodyTransfer)
            .where(
                CustodyTransfer.id == transfer.id,
                CustodyTransfer.evidence_id == evidence.id,
                CustodyTransfer.status == TransferStatus.PENDING.value,
                CustodyTransfer.version == expected_version,
            )
            .values(
                status=TransferStatus.CANCELLED.value,
                version=expected_version + 1,
                response_notes=cleaned_notes,
                resolved_at=resolved_at,
                resolved_by_id=actor.id,
            )
        )
        if res.rowcount != 1:
            raise CustodyConflictError(
                "This transfer request is no longer pending or was already processed."
            )

        to_user = db.get(User, transfer.to_user_id)
        to_name = to_user.full_name if to_user is not None else None

        append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.TRANSFER_CANCELLED.value,
            from_custodian_id=actor.id,
            from_custodian=actor.full_name,
            to_custodian_id=transfer.to_user_id,
            to_custodian=to_name,
            transfer_id=transfer.id,
            notes=cleaned_notes,
            occurred_at=resolved_at,
            update_custodian=False,
        )
        record_audit_event(
            db,
            event_type="custody.transfer_cancelled",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=f"Cancelled pending transfer {transfer.id}.",
        )
        db.commit()
        db.refresh(transfer)
        return transfer
    except CustodyError:
        db.rollback()
        raise


def admin_override_custody(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    to_user_id: str,
    reason: str,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyEvent:
    """Explicit administrator custody override requiring a reason and creating an override event."""
    if actor.role != UserRole.ADMINISTRATOR.value:
        raise CustodyForbiddenError("Only administrators may perform a custody override.")

    cleaned_reason = reason.strip()
    if len(cleaned_reason) < 5:
        raise CustodyError(
            "An explicit override reason (at least 5 characters) is required."
        )

    target = db.get(User, to_user_id.strip())
    if target is None or not target.is_active:
        raise CustodyError("Target custodian must be an active account.")

    if target.role != UserRole.ADMINISTRATOR.value:
        is_member = (
            db.scalar(
                select(CaseMembership.id).where(
                    CaseMembership.case_id == evidence.case_id,
                    CaseMembership.user_id == target.id,
                )
            )
            is not None
        )
        if not is_member:
            raise CustodyError(
                "Target investigator must be assigned to this case before custody override."
            )

    prev_custodian_id = evidence.current_custodian_id
    prev_custodian_name = evidence.current_custodian
    cleaned_notes = notes.strip()
    now = utc_now()

    try:
        pending = get_pending_transfer(db, evidence.id)
        if pending is not None:
            db.execute(
                update(CustodyTransfer)
                .where(
                    CustodyTransfer.id == pending.id,
                    CustodyTransfer.status == TransferStatus.PENDING.value,
                )
                .values(
                    status=TransferStatus.SUPERSEDED.value,
                    version=pending.version + 1,
                    response_notes=f"Superseded by administrator override: {cleaned_reason}",
                    resolved_at=now,
                    resolved_by_id=actor.id,
                )
            )

        event = append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.ADMIN_OVERRIDE.value,
            from_custodian_id=prev_custodian_id,
            from_custodian=prev_custodian_name,
            to_custodian_id=target.id,
            to_custodian=target.full_name,
            reason=cleaned_reason,
            notes=cleaned_notes,
            occurred_at=now,
            new_current_custodian_id=target.id,
            new_current_custodian_name=target.full_name,
            update_custodian=True,
        )
        record_audit_event(
            db,
            event_type="custody.admin_override",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=(
                f"Administrator '{actor.username}' overrode custody to '{target.username}' "
                f"(reason: {cleaned_reason[:120]})."
            ),
        )
        db.commit()
        db.refresh(event)
        return event
    except CustodyError:
        db.rollback()
        raise


def append_custody_amendment(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    amends_event_id: str,
    reason: str,
    notes: str = "",
    ip_address: str | None = None,
) -> CustodyEvent:
    """Append an amendment referencing an existing custody event without modifying history."""
    cleaned_reason = reason.strip()
    if len(cleaned_reason) < 5:
        raise CustodyError(
            "An explicit amendment reason (at least 5 characters) is required."
        )

    target_event = db.scalar(
        select(CustodyEvent).where(
            CustodyEvent.id == amends_event_id.strip(),
            CustodyEvent.evidence_id == evidence.id,
        )
    )
    if target_event is None:
        raise CustodyError(
            "Referenced custody event was not found on this evidence item.", status_code=404
        )

    cleaned_notes = notes.strip()
    try:
        event = append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action=CustodyAction.AMENDMENT.value,
            amends_event_id=target_event.id,
            reason=cleaned_reason,
            notes=cleaned_notes,
            update_custodian=False,
        )
        record_audit_event(
            db,
            event_type="custody.amendment",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=(
                f"Appended amendment to event seq #{target_event.sequence_number} "
                f"({target_event.id})."
            ),
        )
        db.commit()
        db.refresh(event)
        return event
    except CustodyError:
        db.rollback()
        raise


def verify_evidence_custody_chain(db: DBSession, evidence: Evidence) -> ChainVerificationReport:
    """Verify an evidence item's custody chain against its stored expected head and count."""
    events = list_custody_events(db, evidence.id)
    serialized = [serialize_custody_event(e) for e in events]
    return verify_custody_chain(
        serialized,
        expected_evidence_id=evidence.id,
        expected_count=evidence.chain_event_count,
        expected_head_hash=evidence.chain_head_hash,
    )


def export_custody_checkpoint(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Generate and audit a downloadable custody-chain checkpoint JSON document."""
    checkpoint = build_checkpoint_document(
        evidence_id=evidence.id,
        event_count=evidence.chain_event_count,
        chain_head_hash=evidence.chain_head_hash,
        schema_version=CUSTODY_CHAIN_SCHEMA_VERSION,
    )
    record_audit_event(
        db,
        event_type="custody.checkpoint_exported",
        actor_id=actor.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=ip_address,
        detail=(
            f"Exported custody checkpoint (events={evidence.chain_event_count}, "
            f"head={evidence.chain_head_hash[:12]}...)."
        ),
    )
    db.commit()
    return checkpoint


def export_custody_events_bundle(
    db: DBSession,
    *,
    evidence: Evidence,
    actor: User,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Generate and audit a downloadable canonical custody events export for offline verification."""
    events = list_custody_events(db, evidence.id)
    bundle = {
        "export_type": "athar_custody_events",
        "schema_version": CUSTODY_CHAIN_SCHEMA_VERSION,
        "evidence_id": evidence.id,
        "case_id": evidence.case_id,
        "event_count": evidence.chain_event_count,
        "chain_head_hash": evidence.chain_head_hash,
        "generated_at_utc": format_canonical_utc(utc_now()),
        "events": [serialize_custody_event(e) for e in events],
    }
    record_audit_event(
        db,
        event_type="custody.events_exported",
        actor_id=actor.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=ip_address,
        detail=f"Exported {len(events)} custody event record(s) for offline verification.",
    )
    db.commit()
    return bundle
