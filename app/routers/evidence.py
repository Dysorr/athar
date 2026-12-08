from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import HTMLResponse, RedirectResponse, Response, StreamingResponse
from sqlalchemy.orm import Session as DBSession

from app.dependencies import (
    AuthContext,
    assert_session_csrf,
    get_client_ip,
    get_db,
    require_page_auth,
)
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User
from app.schemas import reject_unexpected_form_fields
from app.services.accounts import list_active_investigators
from app.services.audit import record_audit_event
from app.services.authz import get_authorized_case, get_authorized_evidence_in_case
from app.services.cases import list_case_members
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
    list_eligible_override_custodians,
    list_eligible_transfer_recipients,
    request_custody_transfer,
    verify_evidence_custody_chain,
)
from app.services.evidence import (
    EvidenceRegistrationError,
    find_accessible_duplicate_hashes,
    list_case_evidence_with_latest_verification,
    list_evidence_verifications,
    register_evidence,
    verify_evidence_integrity,
)
from app.services.storage import (
    UnsafeStoragePathError,
    resolve_private_storage_path,
    safe_attachment_filename,
)

router = APIRouter(prefix="/cases/{case_id}/evidence", tags=["evidence"])


def _iter_file_chunks(path: Path, chunk_size: int) -> Iterator[bytes]:
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _render_evidence_detail(
    request: Request,
    *,
    auth: AuthContext,
    db: DBSession,
    case: Case,
    evidence: Evidence,
    error_message: str | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    submitting_user = db.get(User, evidence.collected_by_id)
    current_custodian_user = (
        db.get(User, evidence.current_custodian_id) if evidence.current_custodian_id else None
    )
    verifications = list_evidence_verifications(db, evidence.id)
    latest_verification = verifications[0][0] if verifications else None
    duplicate_matches = find_accessible_duplicate_hashes(db, auth.user, evidence)

    custody_events = list_custody_events(db, evidence.id)
    chain_report = verify_evidence_custody_chain(db, evidence)
    pending_transfer = get_pending_transfer(db, evidence.id)
    pending_from_user = (
        db.get(User, pending_transfer.from_user_id) if pending_transfer else None
    )
    pending_to_user = db.get(User, pending_transfer.to_user_id) if pending_transfer else None
    eligible_recipients = (
        list_eligible_transfer_recipients(
            db, case_id=case.id, exclude_user_id=evidence.current_custodian_id
        )
        if evidence.current_custodian_id == auth.user.id and pending_transfer is None
        else []
    )
    eligible_override_users = (
        list_eligible_override_custodians(db, case_id=case.id) if auth.user.is_admin else []
    )

    settings = request.app.state.settings
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="evidence/detail.html",
        context={
            "page_title": f"Evidence {evidence.evidence_number}",
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "environment": settings.env,
            "auth": auth,
            "case": case,
            "evidence": evidence,
            "submitting_user": submitting_user,
            "current_custodian_user": current_custodian_user,
            "verifications": verifications,
            "latest_verification": latest_verification,
            "duplicate_matches": duplicate_matches,
            "custody_events": custody_events,
            "chain_report": chain_report,
            "pending_transfer": pending_transfer,
            "pending_from_user": pending_from_user,
            "pending_to_user": pending_to_user,
            "eligible_recipients": eligible_recipients,
            "eligible_override_users": eligible_override_users,
            "error_message": error_message,
        },
        status_code=status_code,
    )


@router.get("/new", response_class=HTMLResponse)
def register_evidence_page(
    request: Request,
    case_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Dedicated Evidence Registration page for an authorized case."""
    case = get_authorized_case(db, auth.user, case_id)
    settings = request.app.state.settings
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="evidence/new.html",
        context={
            "page_title": f"Register Evidence — {case.case_number}",
            "app_name": settings.app_name,
            "app_version": settings.app_version,
            "environment": settings.env,
            "auth": auth,
            "case": case,
            "max_upload_mib": round(settings.max_upload_bytes / (1024 * 1024), 2),
            "storage_quota_mib": round(settings.storage_quota_bytes / (1024 * 1024), 2),
            "error_message": None,
        },
    )


@router.post("", response_class=HTMLResponse)
async def register_evidence_submit(
    request: Request,
    case_id: str,
    evidence_number: str = Form(default=""),
    title: str = Form(default=""),
    description: str = Form(default=""),
    collection_time: str = Form(default=""),
    collection_timezone: str = Form(default="UTC"),
    collection_source: str = Form(default=""),
    current_custodian: str = Form(default=""),
    csrf_token: str = Form(default=""),
    file: UploadFile = File(...),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    """Register a new evidence item in an authorized case via streaming upload."""
    await reject_unexpected_form_fields(
        request,
        {
            "evidence_number",
            "title",
            "description",
            "collection_time",
            "collection_timezone",
            "collection_source",
            "current_custodian",
            "csrf_token",
            "file",
        },
    )
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    settings = request.app.state.settings

    try:
        evidence = await register_evidence(
            db,
            settings,
            case=case,
            actor=auth.user,
            upload=file,
            evidence_number=evidence_number,
            title=title,
            description=description,
            collection_time=collection_time,
            collection_timezone=collection_timezone,
            collection_source=collection_source,
            current_custodian=current_custodian,
            ip_address=get_client_ip(request),
        )
    except EvidenceRegistrationError as exc:
        members = list_case_members(db, case.id)
        assigned_ids = {user.id for _, user in members}
        available_investigators = (
            [u for u in list_active_investigators(db) if u.id not in assigned_ids]
            if auth.user.is_admin
            else []
        )
        evidence_items = list_case_evidence_with_latest_verification(db, case.id)
        templates = request.app.state.templates
        return templates.TemplateResponse(
            request=request,
            name="cases/detail.html",
            context={
                "page_title": f"Case {case.case_number}",
                "app_name": settings.app_name,
                "app_version": settings.app_version,
                "environment": settings.env,
                "auth": auth,
                "case": case,
                "members": members,
                "available_investigators": available_investigators,
                "evidence_items": evidence_items,
                "max_upload_mib": round(settings.max_upload_bytes / (1024 * 1024), 2),
                "storage_quota_mib": round(settings.storage_quota_bytes / (1024 * 1024), 2),
                "error_message": str(exc),
            },
            status_code=exc.status_code,
        )
    finally:
        await file.close()

    return RedirectResponse(
        url=f"/cases/{case.id}/evidence/{evidence.id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/{evidence_id}", response_class=HTMLResponse)
def evidence_detail_page(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Display evidence details, integrity verification, and tamper-evident custody workflow."""
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    return _render_evidence_detail(request, auth=auth, db=db, case=case, evidence=evidence)


@router.get("/{evidence_id}/download")
def evidence_download(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> StreamingResponse:
    """Stream stored inert evidence bytes to authorized users with attachment + nosniff."""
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
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Stored evidence file is missing.",
        )

    record_audit_event(
        db,
        event_type="evidence.downloaded",
        actor_id=auth.user.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=get_client_ip(request),
        detail=f"Downloaded original bytes for evidence '{evidence.evidence_number}'.",
    )
    db.commit()

    download_name = safe_attachment_filename(evidence.original_filename, evidence.id)
    headers = {
        "Content-Disposition": f'attachment; filename="{download_name}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store",
    }
    return StreamingResponse(
        _iter_file_chunks(file_path, settings.upload_chunk_bytes),
        media_type="application/octet-stream",
        headers=headers,
    )


@router.post("/{evidence_id}/verify")
def evidence_verify_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> RedirectResponse:
    """Recalculate SHA-256 on demand and persist a VerificationResult."""
    assert_session_csrf(auth, csrf_token)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    settings = request.app.state.settings

    verify_evidence_integrity(
        db,
        settings,
        evidence=evidence,
        actor=auth.user,
        notes=notes,
        ip_address=get_client_ip(request),
    )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/transfers")
def custody_request_transfer_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    to_user_id: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        request_custody_transfer(
            db,
            evidence=evidence,
            actor=auth.user,
            to_user_id=to_user_id,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/transfers/{transfer_id}/accept")
def custody_accept_transfer_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        accept_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/transfers/{transfer_id}/decline")
def custody_decline_transfer_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        decline_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/transfers/{transfer_id}/cancel")
def custody_cancel_transfer_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    transfer_id: str,
    version: int = Form(default=1),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        cancel_custody_transfer(
            db,
            evidence=evidence,
            transfer_id=transfer_id,
            actor=auth.user,
            expected_version=version,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/override")
def custody_admin_override_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    to_user_id: str = Form(default=""),
    reason: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        admin_override_custody(
            db,
            evidence=evidence,
            actor=auth.user,
            to_user_id=to_user_id,
            reason=reason,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/{evidence_id}/custody/amendments")
def custody_amendment_submit(
    request: Request,
    case_id: str,
    evidence_id: str,
    amends_event_id: str = Form(default=""),
    reason: str = Form(default=""),
    notes: str = Form(default=""),
    csrf_token: str = Form(default=""),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    assert_session_csrf(auth, csrf_token)
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    try:
        append_custody_amendment(
            db,
            evidence=evidence,
            actor=auth.user,
            amends_event_id=amends_event_id,
            reason=reason,
            notes=notes,
            ip_address=get_client_ip(request),
        )
    except CustodyError as exc:
        return _render_evidence_detail(
            request,
            auth=auth,
            db=db,
            case=case,
            evidence=evidence,
            error_message=str(exc),
            status_code=exc.status_code,
        )
    return RedirectResponse(
        url=f"/cases/{case_id}/evidence/{evidence_id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/{evidence_id}/custody/checkpoint")
def custody_checkpoint_download(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    checkpoint = export_custody_checkpoint(
        db, evidence=evidence, actor=auth.user, ip_address=get_client_ip(request)
    )
    body = json.dumps(checkpoint, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="checkpoint-{evidence.id}.json"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/{evidence_id}/custody/export")
def custody_events_download(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    bundle = export_custody_events_bundle(
        db, evidence=evidence, actor=auth.user, ip_address=get_client_ip(request)
    )
    body = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="custody-events-{evidence.id}.json"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )
