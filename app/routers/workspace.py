from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session as DBSession

from app.dependencies import AuthContext, get_client_ip, get_db, require_page_auth
from app.models.base import utc_now
from app.models.user import User
from app.services.audit import record_audit_event
from app.services.authz import get_authorized_case, get_authorized_evidence_in_case
from app.services.custody import list_custody_events, verify_evidence_custody_chain
from app.services.evidence import list_evidence_verifications
from app.services.reports import (
    build_case_custody_checkpoint_bundle,
    build_case_report_data,
    render_case_inventory_csv,
    safe_report_filename,
)
from app.services.workspace import (
    get_dashboard_summary,
    list_accessible_cases_paginated,
    list_reportable_evidence_paginated,
    list_transfer_inbox,
    list_verification_history_paginated,
)

router = APIRouter(tags=["workspace"])


def _base_context(request: Request, auth: AuthContext, page_title: str) -> dict[str, object]:
    settings = request.app.state.settings
    return {
        "page_title": page_title,
        "app_name": settings.app_name,
        "app_version": settings.app_version,
        "environment": settings.env,
        "auth": auth,
    }


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render the permission-scoped laboratory dashboard with real counts and verification chart."""
    summary = get_dashboard_summary(db, auth.user)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            **_base_context(request, auth, "Dashboard"),
            **summary,
        },
    )


@router.get("/transfers", response_class=HTMLResponse)
def transfers_inbox_page(
    request: Request,
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render the custody transfer inbox for pending and resolved transfers."""
    inbox = list_transfer_inbox(db, auth.user, page=page)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="transfers/inbox.html",
        context={
            **_base_context(request, auth, "Custody Transfer Inbox"),
            **inbox,
        },
    )


@router.get("/verifications", response_class=HTMLResponse)
def verifications_history_page(
    request: Request,
    q: str = Query(default=""),
    status: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render searchable, paginated verification history within authorized cases."""
    items, pagination = list_verification_history_paginated(
        db, auth.user, q=q, status_filter=status, page=page
    )
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="verifications/history.html",
        context={
            **_base_context(request, auth, "Verification History"),
            "items": items,
            "pagination": pagination,
            "q": q,
            "status_filter": status.upper(),
        },
    )


@router.get("/reports", response_class=HTMLResponse)
def reports_export_page(
    request: Request,
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render the Reports & Exports directory for authorized cases and evidence records."""
    cases, _ = list_accessible_cases_paginated(db, auth.user, q=q, page=1, per_page=50)
    items, pagination = list_reportable_evidence_paginated(db, auth.user, q=q, page=page)
    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="reports/index.html",
        context={
            **_base_context(request, auth, "Reports & Exports"),
            "cases": cases,
            "items": items,
            "pagination": pagination,
            "q": q,
        },
    )


@router.get("/cases/{case_id}/report", response_class=HTMLResponse)
def case_printable_report(
    request: Request,
    case_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render an authorization-scoped printable HTML case report suitable for Save as PDF."""
    case = get_authorized_case(db, auth.user, case_id)
    report = build_case_report_data(db, case=case, requesting_user=auth.user)
    record_audit_event(
        db,
        event_type="case.report_viewed",
        actor_id=auth.user.id,
        target_type="case",
        target_id=case.id,
        ip_address=get_client_ip(request),
        detail=f"Viewed printable HTML case report for '{case.case_number}'.",
    )
    db.commit()

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="reports/case_report.html",
        context={
            **_base_context(request, auth, f"Case Report — {case.case_number}"),
            "report": report,
        },
    )


@router.get("/cases/{case_id}/report.json")
def case_report_json_download(
    request: Request,
    case_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    """Download an authorization-scoped structured JSON case report."""
    case = get_authorized_case(db, auth.user, case_id)
    report = build_case_report_data(db, case=case, requesting_user=auth.user)
    record_audit_event(
        db,
        event_type="case.report_exported",
        actor_id=auth.user.id,
        target_type="case",
        target_id=case.id,
        ip_address=get_client_ip(request),
        detail=f"Exported JSON case report for '{case.case_number}'.",
    )
    db.commit()

    filename = safe_report_filename(case.case_number, ".json")
    body = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/cases/{case_id}/report.csv")
def case_report_csv_download(
    request: Request,
    case_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    """Download a formula-injection-safe CSV evidence inventory for an authorized case."""
    case = get_authorized_case(db, auth.user, case_id)
    report = build_case_report_data(db, case=case, requesting_user=auth.user)
    record_audit_event(
        db,
        event_type="case.report_exported",
        actor_id=auth.user.id,
        target_type="case",
        target_id=case.id,
        ip_address=get_client_ip(request),
        detail=f"Exported CSV evidence inventory for '{case.case_number}'.",
    )
    db.commit()

    filename = safe_report_filename(case.case_number, "-inventory.csv")
    csv_text = render_case_inventory_csv(report)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/cases/{case_id}/report/custody.json")
def case_custody_checkpoint_download(
    request: Request,
    case_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> Response:
    """Download canonical custody events plus external checkpoints for all items in a case."""
    case = get_authorized_case(db, auth.user, case_id)
    bundle = build_case_custody_checkpoint_bundle(
        db, case=case, requesting_user=auth.user, ip_address=get_client_ip(request)
    )
    filename = safe_report_filename(case.case_number, "-custody-checkpoints.json")
    body = json.dumps(bundle, indent=2, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return Response(
        content=body,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@router.get("/cases/{case_id}/evidence/{evidence_id}/report", response_class=HTMLResponse)
def evidence_printable_report(
    request: Request,
    case_id: str,
    evidence_id: str,
    auth: AuthContext = Depends(require_page_auth),
    db: DBSession = Depends(get_db),
) -> HTMLResponse:
    """Render a printable, audited evidence integrity and chain-of-custody report."""
    case = get_authorized_case(db, auth.user, case_id)
    evidence = get_authorized_evidence_in_case(db, auth.user, case_id, evidence_id)
    submitting_user = db.get(User, evidence.collected_by_id)
    current_custodian_user = (
        db.get(User, evidence.current_custodian_id) if evidence.current_custodian_id else None
    )
    verifications = list_evidence_verifications(db, evidence.id)
    custody_events = list_custody_events(db, evidence.id)
    chain_report = verify_evidence_custody_chain(db, evidence)

    record_audit_event(
        db,
        event_type="report.viewed",
        actor_id=auth.user.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=get_client_ip(request),
        detail=f"Generated printable custody & verification report for '{evidence.evidence_number}'.",
    )
    db.commit()

    templates = request.app.state.templates
    return templates.TemplateResponse(
        request=request,
        name="reports/evidence_report.html",
        context={
            **_base_context(request, auth, f"Report — {evidence.evidence_number}"),
            "case": case,
            "evidence": evidence,
            "submitting_user": submitting_user,
            "current_custodian_user": current_custodian_user,
            "verifications": verifications,
            "custody_events": custody_events,
            "chain_report": chain_report,
            "generated_at_utc": utc_now(),
        },
    )
