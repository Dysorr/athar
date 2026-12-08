from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session as DBSession

from app.dependencies import (
    AuthContext,
    assert_session_csrf,
    get_client_ip,
    get_db,
    require_api_auth,
)
from app.models.evidence import CustodyTransfer, Evidence, VerificationResult
from app.schemas import reject_unexpected_form_fields
from app.services.audit import record_audit_event
from app.services.authz import (
    get_authorized_case,
    get_authorized_evidence,
    get_authorized_evidence_in_case,
    list_accessible_cases,
)
from app.services.custody import (
    CustodyError,
    accept_custody_transfer,
    admin_override_custody,
    append_custody_amendment,
    cancel_custody_transfer,
    decline_custody_transfer,
    export_custody_checkpoint,
    export_custody_events_bundle,
    get_pending_transfer,
    list_custody_events,
    request_custody_transfer,
    serialize_custody_event,
    verify_evidence_custody_chain,
)
from app.services.evidence import (
    find_accessible_duplicate_hashes,
    list_case_evidence_with_latest_verification,
    list_evidence_verifications,
    verify_evidence_integrity,
)
from app.services.storage import (
    UnsafeStoragePathError,
    resolve_private_storage_path,
    safe_attachment_filename,
)

router = APIRouter(prefix="/api", tags=["api"])


def _serialize_verification(vr: VerificationResult | None) -> dict[str, object] | None:
    if vr is None:
        return None
    return {
        "id": vr.id,
        "status": vr.status,
        "expected_sha256": vr.expected_sha256,
        "actual_sha256": vr.actual_sha256,
        "verified_by_id": vr.verified_by_id,
        "verified_at": vr.verified_at.isoformat(),
        "notes": vr.notes,
    }


def _serialize_transfer(tr: CustodyTransfer | None) -> dict[str, object] | None:
    if tr is None:
        return None
    return {
        "id": tr.id,
        "case_id": tr.case_id,
        "evidence_id": tr.evidence_id,
        "from_user_id": tr.from_user_id,
        "to_user_id": tr.to_user_id,
        "status": tr.status,
        "version": tr.version,
        "request_notes": tr.request_notes,
        "response_notes": tr.response_notes,
        "requested_at": tr.requested_at.isoformat(),
        "resolved_at": tr.resolved_at.isoformat() if tr.resolved_at else None,
        "resolved_by_id": tr.resolved_by_id,
    }


def _serialize_evidence(
    evidence: Evidence,
    latest_verification: VerificationResult | None,
) -> dict[str, object]:
    return {
        "id": evidence.id,
        "case_id": evidence.case_id,
        "evidence_number": evidence.evidence_number,
        "title": evidence.title,
        "description": evidence.description,
        "server_observed": {
            "ingested_at_utc": evidence.ingested_at.isoformat(),
            "size_bytes": evidence.size_bytes,
            "sha256_hex": evidence.sha256_hex,
            "original_filename_untrusted": evidence.original_filename,
            "media_type_untrusted": evidence.content_type,
        },
        "user_supplied": {
            "collection_time_raw": evidence.collection_time_raw,
            "collection_timezone": evidence.collection_timezone,
            "collection_source": evidence.collection_source,
            "submitted_by_id": evidence.collected_by_id,
            "current_custodian": evidence.current_custodian,
        },
        "custody": {
            "current_custodian_id": evidence.current_custodian_id,
            "current_custodian_label": evidence.current_custodian,
            "custody_version": evidence.custody_version,
            "chain_event_count": evidence.chain_event_count,
            "chain_head_hash": evidence.chain_head_hash,
        },
        "latest_verification": _serialize_verification(latest_verification),
    }


def _iter_file_chunks(path: Path, chunk_size: int) -> Iterator[bytes]:
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _require_api_csrf(request: Request, auth: AuthContext, form_token: str) -> None:
    submitted_csrf = form_token or request.headers.get("x-csrf-token")
    assert_session_csrf(auth, submitted_csrf)


@router.get("/cases")
def api_list_cases(
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Return cases accessible to the authenticated user."""
    cases = list_accessible_cases(db, auth.user)
    return {
        "cases": [
            {
                "id": case.id,
                "case_number": case.case_number,
                "title": case.title,
                "status": case.status,
                "created_at": case.created_at.isoformat(),
            }
            for case in cases
        ]
    }


@router.get("/cases/{case_id}")
def api_get_case(
    case_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Return case metadata if authorized; returns 404 for unassigned or nonexistent cases."""
    case = get_authorized_case(db, auth.user, case_id)
    return {
        "id": case.id,
        "case_number": case.case_number,
        "title": case.title,
        "description": case.description,
        "status": case.status,
        "created_at": case.created_at.isoformat(),
    }


@router.get("/cases/{case_id}/evidence")
def api_list_case_evidence(
    case_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Return evidence registered in an authorized case; returns 404 if unassigned."""
    case = get_authorized_case(db, auth.user, case_id)
    items = list_case_evidence_with_latest_verification(db, case.id)
    return {
        "case_id": case.id,
        "evidence": [_serialize_evidence(item, latest) for item, latest in items],
    }


@router.get("/cases/{case_id}/evidence/{evidence_id}")
def api_get_case_evidence(
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Return evidence metadata if case is authorized; returns 404 otherwise."""
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    verifications = list_evidence_verifications(db, evidence.id)
    latest = verifications[0][0] if verifications else None
    duplicates = find_accessible_duplicate_hashes(db, auth.user, evidence)
    payload = _serialize_evidence(evidence, latest)
    payload["accessible_duplicate_hashes"] = [
        {
            "evidence_id": d.evidence_id,
            "evidence_number": d.evidence_number,
            "case_id": d.case_id,
            "case_number": d.case_number,
        }
        for d in duplicates
    ]
    return payload


@router.get("/cases/{case_id}/evidence/{evidence_id}/download")
def api_download_case_evidence(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> StreamingResponse:
    """Stream inert evidence bytes to an authorized user; returns 404 if unassigned."""
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    settings = request.app.state.settings
    try:
        file_path = resolve_private_storage_path(settings, evidence.stored_relpath)
    except UnsafeStoragePathError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Evidence file unavailable."
        ) from exc

    if not file_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Stored evidence file is missing."
        )

    record_audit_event(
        db,
        event_type="evidence.downloaded",
        actor_id=auth.user.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=get_client_ip(request),
        detail=f"API downloaded original bytes for evidence '{evidence.evidence_number}'.",
    )
    db.commit()

    download_name = safe_attachment_filename(evidence.original_filename, evidence.id)
    return StreamingResponse(
        _iter_file_chunks(file_path, settings.upload_chunk_bytes),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{download_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.post("/cases/{case_id}/evidence/{evidence_id}/verify")
async def api_verify_case_evidence(
    request: Request,
    case_id: str,
    evidence_id: str,
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Run on-demand SHA-256 verification for authorized evidence; returns 404 if unassigned."""
    await reject_unexpected_form_fields(request, {"notes", "csrf_token"})
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    settings = request.app.state.settings
    result = verify_evidence_integrity(
        db,
        settings,
        evidence=evidence,
        actor=auth.user,
        notes=notes,
        ip_address=get_client_ip(request),
    )
    return {"verification": _serialize_verification(result)}


@router.get("/cases/{case_id}/evidence/{evidence_id}/custody")
def api_get_custody(
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Return custody state, pending transfer, chain verification, and append-only events."""
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    events = list_custody_events(db, evidence.id)
    report = verify_evidence_custody_chain(db, evidence)
    pending = get_pending_transfer(db, evidence.id)
    return {
        "evidence_id": evidence.id,
        "current_custodian_id": evidence.current_custodian_id,
        "current_custodian_label": evidence.current_custodian,
        "custody_version": evidence.custody_version,
        "pending_transfer": _serialize_transfer(pending),
        "chain_verification": {
            "valid": report.valid,
            "event_count": report.event_count,
            "computed_head_hash": report.computed_head_hash,
            "errors": report.errors,
        },
        "events": [serialize_custody_event(e) for e in events],
    }


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/transfers")
async def api_request_custody_transfer(
    request: Request,
    case_id: str,
    evidence_id: str,
    to_user_id: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    await reject_unexpected_form_fields(request, {"to_user_id", "notes", "csrf_token"})
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        transfer = request_custody_transfer(
            db,
            evidence=evidence,
            actor=auth.user,
            to_user_id=to_user_id,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"transfer": _serialize_transfer(transfer)}


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/transfers/{transfer_id}/accept")
def api_accept_custody_transfer(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        transfer = accept_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"transfer": _serialize_transfer(transfer)}


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/transfers/{transfer_id}/decline")
def api_decline_custody_transfer(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        transfer = decline_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"transfer": _serialize_transfer(transfer)}


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/transfers/{transfer_id}/cancel")
def api_cancel_custody_transfer(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        transfer = cancel_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"transfer": _serialize_transfer(transfer)}


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/override")
def api_admin_override_custody(
    request: Request,
    case_id: str,
    evidence_id: str,
    to_user_id: str = Form(default=""),
    reason: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        event = admin_override_custody(
            db,
            evidence=evidence,
            actor=auth.user,
            to_user_id=to_user_id,
            reason=reason,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"event": serialize_custody_event(event)}


@router.post("/cases/{case_id}/evidence/{evidence_id}/custody/amendments")
def api_append_custody_amendment(
    request: Request,
    case_id: str,
    evidence_id: str,
    amends_event_id: str = Form(default=""),
    reason: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    _require_api_csrf(request, auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        event = append_custody_amendment(
            db,
            evidence=evidence,
            actor=auth.user,
            amends_event_id=amends_event_id,
            reason=reason,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    return {"event": serialize_custody_event(event)}


@router.get("/cases/{case_id}/evidence/{evidence_id}/custody/checkpoint")
def api_export_custody_checkpoint(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    return export_custody_checkpoint(
        db, evidence=evidence, actor=auth.user, ip_address=get_client_ip(request)
    )


@router.get("/cases/{case_id}/evidence/{evidence_id}/custody/export")
def api_export_custody_events(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    return export_custody_events_bundle(
        db, evidence=evidence, actor=auth.user, ip_address=get_client_ip(request)
    )


@router.get("/evidence/{evidence_id}")
def api_get_evidence_by_id(
    evidence_id: str,
    auth: AuthContext = Depends(require_api_auth),
    db: DBSession = Depends(get_db),
) -> dict[str, object]:
    """Direct evidence lookup guarded by case membership; returns 404 if unassigned."""
    evidence = get_authorized_evidence(db, auth.user, evidence_id)
    verifications = list_evidence_verifications(db, evidence.id)
    latest = verifications[0][0] if verifications else None
    return _serialize_evidence(evidence, latest)
