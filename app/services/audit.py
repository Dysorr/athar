from __future__ import annotations

from sqlalchemy.orm import Session as DBSession

from app.models.audit import AuditEvent


def record_audit_event(
    db: DBSession,
    *,
    event_type: str,
    actor_id: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    ip_address: str | None = None,
    detail: str = "",
) -> AuditEvent:
    """Append an AuditEvent to the current transaction without secrets or tokens."""
    event = AuditEvent(
        actor_id=actor_id,
        event_type=event_type,
        target_type=target_type,
        target_id=target_id,
        ip_address=ip_address,
        detail=detail,
    )
    db.add(event)
    return event
