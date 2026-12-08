from __future__ import annotations

import csv
import io
import re
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session as DBSession

from app.models.base import utc_now
from app.models.case import Case
from app.models.evidence import CustodyTransfer, Evidence
from app.models.user import User
from app.services.cases import list_case_members
from app.services.custody import (
    export_custody_checkpoint,
    export_custody_events_bundle,
    list_custody_events,
    verify_evidence_custody_chain,
)
from app.services.evidence import list_evidence_verifications

REPORT_SCHEMA_VERSION = "1.0"

STANDARD_LIMITATIONS: tuple[str, ...] = (
    "SHA-256 verification checks byte-level integrity after ingestion into Athar; it does not prove authenticity, origin, or trustworthiness prior to ingestion.",
    "Collection timestamps, timezones, and collection sources are user-supplied metadata and are not independently verified by Athar.",
    "Custody events and transfers record in-lab accountability within Athar; they are not independent proof of physical possession outside the lab.",
    "Per-evidence custody hash chains and exported checkpoints are tamper-evident aids, not digital signatures, legal certifications, or trusted third-party timestamps.",
    "Athar is an educational digital evidence integrity and custody laboratory; reports make no claim of legal admissibility, forensic certification, or immutable storage.",
)

_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection in CSV cell values."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    stripped = text.lstrip(" ")
    if text[0] in _CSV_DANGEROUS_PREFIXES or (stripped and stripped[0] in _CSV_DANGEROUS_PREFIXES):
        return f"'{text}"
    return text


def safe_report_filename(case_number: str, suffix: str) -> str:
    """Return an ASCII-safe attachment filename for case reports."""
    cleaned = _SAFE_SLUG_RE.sub("_", case_number.strip()).strip("._-") or "case"
    return f"athar-case-report-{cleaned[:64]}{suffix}"


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _detect_synthetic_demo(case: Case, evidence_list: list[Evidence]) -> bool:
    haystack = " ".join(
        [
            case.case_number,
            case.title,
            case.description,
            *[f"{ev.evidence_number} {ev.title} {ev.description} {ev.collection_source}" for ev in evidence_list],
        ]
    ).upper()
    return "SYNTHETIC" in haystack or "DEMO-SYNTH" in haystack


def build_case_report_data(
    db: DBSession,
    *,
    case: Case,
    requesting_user: User,
) -> dict[str, Any]:
    """Assemble an authorization-scoped structured report for a single case.

    Never embeds raw evidence bytes, password hashes, or session tokens.
    """
    generated_at = utc_now()
    members = list_case_members(db, case.id)
    evidence_list = list(
        db.scalars(
            select(Evidence)
            .where(Evidence.case_id == case.id)
            .order_by(Evidence.ingested_at.asc(), Evidence.id.asc())
        ).all()
    )

    user_ids: set[str] = {requesting_user.id, case.created_by_id}
    for _, u in members:
        user_ids.add(u.id)
    for ev in evidence_list:
        user_ids.add(ev.collected_by_id)
        if ev.current_custodian_id:
            user_ids.add(ev.current_custodian_id)

    transfers = list(
        db.scalars(
            select(CustodyTransfer)
            .where(CustodyTransfer.case_id == case.id)
            .order_by(CustodyTransfer.requested_at.asc(), CustodyTransfer.id.asc())
        ).all()
    )
    for tr in transfers:
        user_ids.add(tr.from_user_id)
        user_ids.add(tr.to_user_id)
        if tr.resolved_by_id:
            user_ids.add(tr.resolved_by_id)

    users_by_id: dict[str, User] = {
        u.id: u for u in db.scalars(select(User).where(User.id.in_(user_ids))).all()
    }

    transfers_by_evidence: dict[str, list[CustodyTransfer]] = {}
    for tr in transfers:
        transfers_by_evidence.setdefault(tr.evidence_id, []).append(tr)

    evidence_entries: list[dict[str, Any]] = []
    for ev in evidence_list:
        submitting_user = users_by_id.get(ev.collected_by_id)
        custodian_user = (
            users_by_id.get(ev.current_custodian_id) if ev.current_custodian_id else None
        )
        verifications = list_evidence_verifications(db, ev.id)
        custody_events = list_custody_events(db, ev.id)
        chain_report = verify_evidence_custody_chain(db, ev)
        ev_transfers = transfers_by_evidence.get(ev.id, [])

        latest_vr = verifications[0][0] if verifications else None

        evidence_entries.append(
            {
                "id": ev.id,
                "evidence_number": ev.evidence_number,
                "title": ev.title,
                "description": ev.description,
                "server_ingestion_facts": {
                    "ingested_at_utc": _iso_utc(ev.ingested_at),
                    "size_bytes": ev.size_bytes,
                    "original_sha256": ev.sha256_hex,
                    "original_filename_untrusted": ev.original_filename,
                    "declared_content_type_untrusted": ev.content_type,
                },
                "user_collection_facts_unverified": {
                    "collection_time_raw": ev.collection_time_raw,
                    "collection_timezone": ev.collection_timezone,
                    "collection_source": ev.collection_source,
                    "submitted_by_username": submitting_user.username if submitting_user else None,
                    "submitted_by_full_name": submitting_user.full_name if submitting_user else None,
                },
                "current_lab_custodian": {
                    "label": ev.current_custodian,
                    "username": custodian_user.username if custodian_user else None,
                    "full_name": custodian_user.full_name if custodian_user else None,
                },
                "latest_verification_status": latest_vr.status if latest_vr else "NEVER_VERIFIED",
                "latest_verification_at_utc": _iso_utc(latest_vr.verified_at) if latest_vr else None,
                "verification_history": [
                    {
                        "id": vr.id,
                        "verified_at_utc": _iso_utc(vr.verified_at),
                        "status": vr.status,
                        "expected_sha256": vr.expected_sha256,
                        "actual_sha256": vr.actual_sha256,
                        "operator_username": op.username,
                        "operator_full_name": op.full_name,
                        "notes": vr.notes,
                    }
                    for vr, op in verifications
                ],
                "custody_chain_verification": {
                    "valid": chain_report.valid,
                    "event_count": ev.chain_event_count,
                    "head_hash": ev.chain_head_hash,
                    "errors": list(chain_report.errors),
                },
                "custody_events": [
                    {
                        "id": ce.id,
                        "sequence_number": ce.sequence_number,
                        "occurred_at_utc": ce.occurred_at_iso,
                        "action": ce.action,
                        "actor_username": ce.actor_username,
                        "from_custodian": ce.from_custodian,
                        "to_custodian": ce.to_custodian,
                        "reason": ce.reason,
                        "notes": ce.notes,
                        "amends_event_id": ce.amends_event_id,
                        "previous_hash": ce.prev_event_hash,
                        "event_hash": ce.event_hash,
                    }
                    for ce in custody_events
                ],
                "transfer_outcomes": [
                    {
                        "id": tr.id,
                        "status": tr.status,
                        "from_username": users_by_id[tr.from_user_id].username
                        if tr.from_user_id in users_by_id
                        else None,
                        "to_username": users_by_id[tr.to_user_id].username
                        if tr.to_user_id in users_by_id
                        else None,
                        "requested_at_utc": _iso_utc(tr.requested_at),
                        "resolved_at_utc": _iso_utc(tr.resolved_at),
                        "request_notes": tr.request_notes,
                        "resolution_notes": tr.response_notes,
                    }
                    for tr in ev_transfers
                ],
            }
        )

    is_synthetic = _detect_synthetic_demo(case, evidence_list)
    creator = users_by_id.get(case.created_by_id)

    return {
        "report_version": REPORT_SCHEMA_VERSION,
        "generated_at_utc": _iso_utc(generated_at),
        "requested_by": {
            "username": requesting_user.username,
            "full_name": requesting_user.full_name,
            "role": requesting_user.role,
        },
        "synthetic_data_notice": (
            "SYNTHETIC DEMONSTRATION DATA — Contains fictional records and disposable synthetic files for educational demonstration only."
            if is_synthetic
            else None
        ),
        "is_synthetic_demo": is_synthetic,
        "limitations": list(STANDARD_LIMITATIONS),
        "case": {
            "id": case.id,
            "case_number": case.case_number,
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "created_at_utc": _iso_utc(case.created_at),
            "created_by_username": creator.username if creator else None,
            "assigned_members": [
                {
                    "username": user.username,
                    "full_name": user.full_name,
                    "role": user.role,
                    "assigned_at_utc": _iso_utc(membership.assigned_at),
                }
                for membership, user in members
            ],
        },
        "evidence_inventory": evidence_entries,
    }


def render_case_inventory_csv(report: dict[str, Any]) -> str:
    """Render an authorization-scoped CSV evidence inventory with formula-injection mitigation."""
    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow(
        [
            "report_version",
            "generated_at_utc",
            "requested_by_username",
            "case_number",
            "synthetic_demo",
            "evidence_id",
            "evidence_number",
            "title",
            "original_sha256",
            "size_bytes",
            "server_ingested_at_utc",
            "user_collection_time_unverified",
            "user_collection_timezone",
            "user_collection_source",
            "original_filename_untrusted",
            "current_lab_custodian",
            "latest_verification_status",
            "latest_verification_at_utc",
            "custody_chain_valid",
            "custody_event_count",
            "custody_head_hash",
        ]
    )

    case_num = report["case"]["case_number"]
    req_user = report["requested_by"]["username"]
    is_synth = "YES" if report["is_synthetic_demo"] else "NO"

    for ev in report["evidence_inventory"]:
        ing = ev["server_ingestion_facts"]
        col = ev["user_collection_facts_unverified"]
        chain = ev["custody_chain_verification"]
        cust = ev["current_lab_custodian"]
        row = [
            report["report_version"],
            report["generated_at_utc"],
            req_user,
            case_num,
            is_synth,
            ev["id"],
            ev["evidence_number"],
            ev["title"],
            ing["original_sha256"],
            ing["size_bytes"],
            ing["ingested_at_utc"],
            col["collection_time_raw"],
            col["collection_timezone"],
            col["collection_source"],
            ing["original_filename_untrusted"],
            cust["username"] or cust["label"],
            ev["latest_verification_status"],
            ev["latest_verification_at_utc"] or "",
            "VALID" if chain["valid"] else "INVALID",
            chain["event_count"],
            chain["head_hash"],
        ]
        writer.writerow([sanitize_csv_cell(cell) for cell in row])

    return output.getvalue()


def build_case_custody_checkpoint_bundle(
    db: DBSession,
    *,
    case: Case,
    requesting_user: User,
    ip_address: str | None = None,
) -> dict[str, Any]:
    """Export canonical custody events and external checkpoints for every item in a case."""
    evidence_list = list(
        db.scalars(
            select(Evidence)
            .where(Evidence.case_id == case.id)
            .order_by(Evidence.ingested_at.asc(), Evidence.id.asc())
        ).all()
    )
    items: list[dict[str, Any]] = []
    for ev in evidence_list:
        checkpoint = export_custody_checkpoint(
            db, evidence=ev, actor=requesting_user, ip_address=ip_address
        )
        events_bundle = export_custody_events_bundle(
            db, evidence=ev, actor=requesting_user, ip_address=ip_address
        )
        items.append(
            {
                "evidence_id": ev.id,
                "evidence_number": ev.evidence_number,
                "checkpoint": checkpoint,
                "events_bundle": events_bundle,
            }
        )

    is_synthetic = _detect_synthetic_demo(case, evidence_list)
    return {
        "report_version": REPORT_SCHEMA_VERSION,
        "generated_at_utc": _iso_utc(utc_now()),
        "requested_by": {
            "username": requesting_user.username,
            "full_name": requesting_user.full_name,
            "role": requesting_user.role,
        },
        "case_id": case.id,
        "case_number": case.case_number,
        "is_synthetic_demo": is_synthetic,
        "limitations": list(STANDARD_LIMITATIONS),
        "evidence_custody_exports": items,
    }
