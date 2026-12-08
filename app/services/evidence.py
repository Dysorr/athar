from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import UploadFile
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session as DBSession

from app.config import Settings
from app.models.base import new_uuid, utc_now
from app.models.case import Case, CaseMembership
from app.models.evidence import Evidence, VerificationResult, VerificationStatus
from app.models.user import User, UserRole
from app.services.audit import record_audit_event
from app.services.custody import append_custody_event_in_tx
from app.services.storage import (
    InsufficientDiskSpaceError,
    UnsafeStoragePathError,
    check_available_disk_space,
    compute_evidence_disk_usage,
    ensure_private_directories,
    resolve_private_storage_path,
    safe_unlink,
    sanitize_display_filename,
)


class EvidenceRegistrationError(Exception):
    """Base error for evidence registration failures."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class EvidenceOversizeError(EvidenceRegistrationError):
    """Raised when actual received bytes exceed ATHAR_MAX_UPLOAD_BYTES."""

    def __init__(self, max_bytes: int) -> None:
        super().__init__(
            f"Upload exceeds the maximum allowed file size ({max_bytes} bytes).",
            status_code=413,
        )


class EvidenceQuotaExceededError(EvidenceRegistrationError):
    """Raised when storing the file would exceed ATHAR_STORAGE_QUOTA_BYTES."""

    def __init__(self, quota_bytes: int) -> None:
        super().__init__(
            f"Upload exceeds the configured laboratory storage quota ({quota_bytes} bytes).",
            status_code=507,
        )


@dataclass(frozen=True)
class DuplicateHashMatch:
    evidence_id: str
    evidence_number: str
    case_id: str
    case_number: str


def _parse_collection_timestamp(
    collection_time_input: str,
    collection_timezone_input: str,
) -> tuple[str, str, datetime]:
    """Validate investigator-supplied collection time and timezone (user-supplied fact)."""
    raw_time = collection_time_input.strip()
    raw_tz = collection_timezone_input.strip()
    if not raw_time:
        raise EvidenceRegistrationError("Collection time is required.")
    if not raw_tz:
        raise EvidenceRegistrationError("Collection timezone is required.")

    # Parse ISO-8601 date/time (e.g., 2026-12-08T10:30 or 2026-12-08T10:30:00+03:00)
    normalized_iso = raw_time.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized_iso)
    except ValueError as exc:
        raise EvidenceRegistrationError(
            "Collection time must be a valid ISO-8601 timestamp (for example, 2026-12-08T10:30)."
        ) from exc

    tzinfo_obj: timezone | ZoneInfo
    if raw_tz.upper() == "UTC":
        tzinfo_obj = UTC
    elif raw_tz.startswith(("+", "-")) and len(raw_tz) in (5, 6):
        offset_str = raw_tz.replace(":", "")
        try:
            sign = 1 if offset_str[0] == "+" else -1
            hours = int(offset_str[1:3])
            minutes = int(offset_str[3:5])
            if hours > 23 or minutes > 59:
                raise ValueError("Invalid offset")
            from datetime import timedelta

            tzinfo_obj = timezone(sign * timedelta(hours=hours, minutes=minutes))
        except ValueError as exc:
            raise EvidenceRegistrationError(
                "Collection timezone must be UTC, an IANA zone (e.g., Asia/Amman), or ±HH:MM."
            ) from exc
    else:
        try:
            tzinfo_obj = ZoneInfo(raw_tz)
        except ZoneInfoNotFoundError as exc:
            raise EvidenceRegistrationError(
                "Collection timezone must be UTC, an IANA zone (e.g., Asia/Amman), or ±HH:MM."
            ) from exc

    if parsed.tzinfo is None:
        aware = parsed.replace(tzinfo=tzinfo_obj)
    else:
        aware = parsed

    display_raw = f"{raw_time} ({raw_tz})" if parsed.tzinfo is None else raw_time
    return display_raw[:64], raw_tz[:64], aware.astimezone(UTC)


def _current_lab_used_bytes(db: DBSession, settings: Settings) -> int:
    db_sum = int(db.scalar(select(func.coalesce(func.sum(Evidence.size_bytes), 0))) or 0)
    disk_sum = compute_evidence_disk_usage(settings)
    return max(db_sum, disk_sum)


async def register_evidence(
    db: DBSession,
    settings: Settings,
    *,
    case: Case,
    actor: User,
    upload: UploadFile,
    evidence_number: str,
    title: str,
    description: str,
    collection_time: str,
    collection_timezone: str,
    collection_source: str,
    current_custodian: str | None = None,
    ip_address: str | None = None,
) -> Evidence:
    """Stream an evidence upload to private storage, compute SHA-256, and register metadata.

    Enforces actual received bytes against ATHAR_MAX_UPLOAD_BYTES and ATHAR_STORAGE_QUOTA_BYTES,
    never reads the entire upload into memory, never uses uploaded filenames as disk paths,
    and cleans up temporary or moved files on any failure or rollback.
    """
    cleaned_number = evidence_number.strip()
    cleaned_title = title.strip()
    cleaned_description = description.strip()
    cleaned_source = collection_source.strip()
    cleaned_custodian = (current_custodian or "").strip() or actor.full_name
    if cleaned_custodian != actor.full_name:
        raise EvidenceRegistrationError("Initial custodian must be the submitting account. Use the custody transfer workflow to change custody.")

    if not cleaned_number or len(cleaned_number) > 64:
        raise EvidenceRegistrationError("Evidence label/number must be 1 to 64 characters.")
    if not cleaned_title or len(cleaned_title) > 200:
        raise EvidenceRegistrationError("Evidence title must be 1 to 200 characters.")
    if not cleaned_source or len(cleaned_source) > 255:
        raise EvidenceRegistrationError("Collection source/method must be 1 to 255 characters.")
    if len(cleaned_custodian) > 120:
        raise EvidenceRegistrationError("Current custodian must be at most 120 characters.")

    collection_time_raw, cleaned_tz, collected_at_utc = _parse_collection_timestamp(
        collection_time, collection_timezone
    )

    if (
        db.scalar(
            select(Evidence.id).where(
                Evidence.case_id == case.id,
                Evidence.evidence_number == cleaned_number,
            )
        )
        is not None
    ):
        raise EvidenceRegistrationError(
            f"Evidence label '{cleaned_number}' already exists in this case."
        )

    directories = ensure_private_directories(settings)
    evidence_id = new_uuid()
    stored_relpath = f"evidence/{evidence_id}.bin"
    tmp_relpath = f"tmp/{evidence_id}.part"

    try:
        final_path = resolve_private_storage_path(settings, stored_relpath)
        tmp_path = resolve_private_storage_path(settings, tmp_relpath)
    except UnsafeStoragePathError as exc:
        raise EvidenceRegistrationError(str(exc), status_code=500) from exc

    used_before = _current_lab_used_bytes(db, settings)
    if used_before >= settings.storage_quota_bytes:
        raise EvidenceQuotaExceededError(settings.storage_quota_bytes)

    remaining_quota = settings.storage_quota_bytes - used_before
    # Require at least one chunk of free disk space before starting
    try:
        check_available_disk_space(directories["tmp"], min(settings.upload_chunk_bytes, 4096))
    except InsufficientDiskSpaceError as exc:
        raise EvidenceRegistrationError(str(exc), status_code=507) from exc

    display_filename = sanitize_display_filename(upload.filename)
    untrusted_media_type = (upload.content_type or "application/octet-stream").strip()[:128]
    if not untrusted_media_type:
        untrusted_media_type = "application/octet-stream"

    hasher = hashlib.sha256()
    received_bytes = 0
    chunk_size = settings.upload_chunk_bytes
    moved_to_final = False

    try:
        with open(tmp_path, "wb") as handle:
            while True:
                chunk = await upload.read(chunk_size)
                if not chunk:
                    break
                received_bytes += len(chunk)
                if received_bytes > settings.max_upload_bytes:
                    raise EvidenceOversizeError(settings.max_upload_bytes)
                if received_bytes > remaining_quota:
                    raise EvidenceQuotaExceededError(settings.storage_quota_bytes)
                check_available_disk_space(directories["tmp"], len(chunk))
                handle.write(chunk)
                hasher.update(chunk)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(tmp_path, final_path)
        moved_to_final = True

        ingested_at = utc_now()
        evidence = Evidence(
            id=evidence_id,
            case_id=case.id,
            evidence_number=cleaned_number,
            title=cleaned_title,
            description=cleaned_description,
            original_filename=display_filename,
            content_type=untrusted_media_type,
            stored_relpath=stored_relpath,
            size_bytes=received_bytes,
            sha256_hex=hasher.hexdigest(),
            ingested_at=ingested_at,
            collection_time_raw=collection_time_raw,
            collection_timezone=cleaned_tz,
            collection_source=cleaned_source,
            collected_at=collected_at_utc,
            collected_by_id=actor.id,
            current_custodian=cleaned_custodian,
            current_custodian_id=actor.id,
        )
        db.add(evidence)
        db.flush()

        append_custody_event_in_tx(
            db,
            evidence=evidence,
            actor=actor,
            action="registered",
            to_custodian_id=actor.id,
            to_custodian=cleaned_custodian,
            notes=f"Initial registration ({evidence.size_bytes} bytes, sha256={evidence.sha256_hex[:12]}...).",
            occurred_at=ingested_at,
            update_custodian=False,
        )

        record_audit_event(
            db,
            event_type="evidence.registered",
            actor_id=actor.id,
            target_type="evidence",
            target_id=evidence.id,
            ip_address=ip_address,
            detail=(
                f"Registered evidence '{evidence.evidence_number}' "
                f"({evidence.size_bytes} bytes, sha256={evidence.sha256_hex[:12]}...)."
            ),
        )
        db.commit()
        db.refresh(evidence)
        return evidence
    except InsufficientDiskSpaceError as exc:
        db.rollback()
        safe_unlink(tmp_path)
        if moved_to_final:
            safe_unlink(final_path)
        raise EvidenceRegistrationError(str(exc), status_code=507) from exc
    except EvidenceRegistrationError:
        db.rollback()
        safe_unlink(tmp_path)
        if moved_to_final:
            safe_unlink(final_path)
        raise
    except IntegrityError as exc:
        db.rollback()
        safe_unlink(tmp_path)
        if moved_to_final:
            safe_unlink(final_path)
        raise EvidenceRegistrationError(
            "Evidence could not be saved due to a database constraint conflict.",
            status_code=409,
        ) from exc
    except (OSError, SQLAlchemyError, Exception) as exc:
        db.rollback()
        safe_unlink(tmp_path)
        if moved_to_final:
            safe_unlink(final_path)
        raise EvidenceRegistrationError(
            "Evidence registration failed and partial files were cleaned up.",
            status_code=500,
        ) from exc


def list_case_evidence_with_latest_verification(
    db: DBSession,
    case_id: str,
) -> list[tuple[Evidence, VerificationResult | None]]:
    """Return all evidence items in a case paired with their most recent VerificationResult."""
    items = list(
        db.scalars(
            select(Evidence)
            .where(Evidence.case_id == case_id)
            .order_by(Evidence.ingested_at.desc())
        ).all()
    )
    results: list[tuple[Evidence, VerificationResult | None]] = []
    for item in items:
        latest = db.scalar(
            select(VerificationResult)
            .where(VerificationResult.evidence_id == item.id)
            .order_by(VerificationResult.verified_at.desc())
            .limit(1)
        )
        results.append((item, latest))
    return results


def list_evidence_verifications(
    db: DBSession,
    evidence_id: str,
) -> list[tuple[VerificationResult, User]]:
    """Return verification history for an evidence item paired with the operator."""
    rows = db.execute(
        select(VerificationResult, User)
        .join(User, VerificationResult.verified_by_id == User.id)
        .where(VerificationResult.evidence_id == evidence_id)
        .order_by(VerificationResult.verified_at.desc())
    ).all()
    return [(vr, operator) for vr, operator in rows]


def find_accessible_duplicate_hashes(
    db: DBSession,
    user: User,
    evidence: Evidence,
) -> list[DuplicateHashMatch]:
    """Find other evidence records with the same SHA-256 strictly within cases accessible to user.

    Never discloses duplicates belonging to inaccessible cases.
    """
    query = (
        select(Evidence.id, Evidence.evidence_number, Case.id, Case.case_number)
        .join(Case, Evidence.case_id == Case.id)
        .where(
            Evidence.sha256_hex == evidence.sha256_hex,
            Evidence.id != evidence.id,
        )
    )
    if user.role != UserRole.ADMINISTRATOR.value:
        query = query.join(
            CaseMembership, CaseMembership.case_id == Case.id
        ).where(CaseMembership.user_id == user.id)

    rows = db.execute(query.order_by(Case.case_number.asc(), Evidence.evidence_number.asc())).all()
    return [
        DuplicateHashMatch(
            evidence_id=row[0],
            evidence_number=row[1],
            case_id=row[2],
            case_number=row[3],
        )
        for row in rows
    ]


def verify_evidence_integrity(
    db: DBSession,
    settings: Settings,
    *,
    evidence: Evidence,
    actor: User,
    notes: str = "",
    ip_address: str | None = None,
) -> VerificationResult:
    """Recalculate a stored evidence file's SHA-256 on demand and persist the result.

    Never overwrites evidence.sha256_hex and never exposes filesystem paths or stack traces
    in persisted ERROR details.
    """
    cleaned_notes = notes.strip()
    actual_sha256: str | None = None
    result_status: str
    detail_note = cleaned_notes

    try:
        file_path = resolve_private_storage_path(settings, evidence.stored_relpath)
    except UnsafeStoragePathError:
        result_status = VerificationStatus.ERROR.value
        detail_note = (
            "Stored file path failed safety validation."
            if not cleaned_notes
            else f"{cleaned_notes} (Stored file path failed safety validation.)"
        )
    else:
        if not file_path.exists():
            result_status = VerificationStatus.MISSING.value
            detail_note = (
                "Stored evidence file is missing from private storage."
                if not cleaned_notes
                else f"{cleaned_notes} (Stored evidence file is missing from private storage.)"
            )
        elif not file_path.is_file():
            result_status = VerificationStatus.ERROR.value
            detail_note = (
                "Stored evidence target is not a regular file."
                if not cleaned_notes
                else f"{cleaned_notes} (Stored evidence target is not a regular file.)"
            )
        else:
            try:
                hasher = hashlib.sha256()
                with open(file_path, "rb") as handle:
                    while True:
                        chunk = handle.read(settings.upload_chunk_bytes)
                        if not chunk:
                            break
                        hasher.update(chunk)
                actual_sha256 = hasher.hexdigest()
                if hmac.compare_digest(actual_sha256, evidence.sha256_hex):
                    result_status = VerificationStatus.MATCH.value
                else:
                    result_status = VerificationStatus.MISMATCH.value
            except OSError:
                result_status = VerificationStatus.ERROR.value
                actual_sha256 = None
                detail_note = (
                    "Unable to read stored evidence file due to a storage I/O error."
                    if not cleaned_notes
                    else f"{cleaned_notes} (Unable to read stored evidence file due to a storage I/O error.)"
                )

    verification = VerificationResult(
        case_id=evidence.case_id,
        evidence_id=evidence.id,
        verified_by_id=actor.id,
        expected_sha256=evidence.sha256_hex,
        actual_sha256=actual_sha256,
        status=result_status,
        notes=detail_note,
        verified_at=utc_now(),
    )
    db.add(verification)
    db.flush()

    record_audit_event(
        db,
        event_type="evidence.verified",
        actor_id=actor.id,
        target_type="evidence",
        target_id=evidence.id,
        ip_address=ip_address,
        detail=f"Integrity verification recorded with status={result_status}.",
    )
    db.commit()
    db.refresh(verification)
    return verification
