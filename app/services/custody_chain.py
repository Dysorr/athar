from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

CUSTODY_CHAIN_SCHEMA_VERSION = 1
GENESIS_PREV_HASH = "0" * 64
CHECKPOINT_NOTICE = (
    "Retaining this checkpoint outside Athar helps detect later custody-chain rewriting "
    "or truncation. It is not a cryptographic digital signature or a trusted third-party timestamp."
)


def format_canonical_utc(dt: datetime) -> str:
    """Format a datetime as a fixed canonical UTC ISO-8601 string with microsecond precision."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    utc_dt = dt.astimezone(UTC)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def build_canonical_event_payload(
    *,
    schema_version: int,
    evidence_id: str,
    case_id: str,
    event_id: str,
    sequence_number: int,
    action: str,
    actor_id: str,
    actor_username: str,
    from_custodian_id: str | None,
    from_custodian: str | None,
    to_custodian_id: str | None,
    to_custodian: str | None,
    transfer_id: str | None,
    amends_event_id: str | None,
    location: str | None,
    reason: str,
    notes: str,
    occurred_at_utc: str,
    prev_event_hash: str,
) -> dict[str, Any]:
    """Build the canonical payload dictionary hashed for a custody event."""
    return {
        "schema_version": int(schema_version),
        "evidence_id": str(evidence_id),
        "case_id": str(case_id),
        "event_id": str(event_id),
        "sequence_number": int(sequence_number),
        "action": str(action),
        "actor_id": str(actor_id),
        "actor_username": str(actor_username),
        "from_custodian_id": from_custodian_id,
        "from_custodian": from_custodian,
        "to_custodian_id": to_custodian_id,
        "to_custodian": to_custodian,
        "transfer_id": transfer_id,
        "amends_event_id": amends_event_id,
        "location": location,
        "reason": str(reason),
        "notes": str(notes),
        "occurred_at_utc": str(occurred_at_utc),
        "prev_event_hash": str(prev_event_hash),
    }


def serialize_canonical_payload(payload: dict[str, Any]) -> bytes:
    """Deterministically serialize a canonical event payload to UTF-8 JSON bytes."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_custody_event_hash(payload: dict[str, Any]) -> str:
    """Compute the lowercase hex SHA-256 hash of a canonical custody event payload."""
    return hashlib.sha256(serialize_canonical_payload(payload)).hexdigest()


def build_checkpoint_document(
    *,
    evidence_id: str,
    event_count: int,
    chain_head_hash: str,
    schema_version: int = CUSTODY_CHAIN_SCHEMA_VERSION,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Create a downloadable custody chain checkpoint JSON structure."""
    ts = format_canonical_utc(generated_at or datetime.now(UTC))
    return {
        "checkpoint_type": "athar_custody_checkpoint",
        "schema_version": int(schema_version),
        "evidence_id": str(evidence_id),
        "event_count": int(event_count),
        "chain_head_hash": str(chain_head_hash),
        "generated_at_utc": ts,
        "notice": CHECKPOINT_NOTICE,
    }


@dataclass
class ChainVerificationReport:
    valid: bool
    evidence_id: str
    event_count: int
    computed_head_hash: str
    errors: list[str] = field(default_factory=list)


def verify_custody_chain(
    events: list[dict[str, Any]],
    *,
    expected_evidence_id: str | None = None,
    expected_count: int | None = None,
    expected_head_hash: str | None = None,
) -> ChainVerificationReport:
    """Verify an ordered list of canonical custody event records against hash-chain invariants.

    Detects changed payloads, broken links, missing intermediate events, unexpected ordering,
    unsupported schema versions, and inconsistency with a stored or exported expected head/count.
    """
    errors: list[str] = []
    evidence_id = expected_evidence_id or (
        str(events[0].get("evidence_id", "")) if events else ""
    )

    prev_hash = GENESIS_PREV_HASH
    for idx, raw_event in enumerate(events, start=1):
        event_ev_id = raw_event.get("evidence_id")
        if evidence_id and event_ev_id != evidence_id:
            errors.append(
                f"Event at position {idx} belongs to evidence '{event_ev_id}', expected '{evidence_id}'."
            )

        schema_ver = raw_event.get("schema_version")
        if schema_ver != CUSTODY_CHAIN_SCHEMA_VERSION:
            errors.append(
                f"Event at position {idx} has unsupported schema_version '{schema_ver}'."
            )

        seq = raw_event.get("sequence_number")
        if seq != idx:
            errors.append(
                f"Unexpected ordering or missing event at position {idx}: "
                f"found sequence_number={seq}, expected {idx}."
            )

        stored_prev = raw_event.get("prev_event_hash")
        if not isinstance(stored_prev, str) or not hmac.compare_digest(stored_prev, prev_hash):
            errors.append(
                f"Broken hash link at sequence {seq} (position {idx}): "
                f"prev_event_hash does not match prior event hash."
            )

        required_fields = (
            "schema_version",
            "evidence_id",
            "case_id",
            "event_id",
            "sequence_number",
            "action",
            "actor_id",
            "actor_username",
            "from_custodian_id",
            "from_custodian",
            "to_custodian_id",
            "to_custodian",
            "transfer_id",
            "amends_event_id",
            "location",
            "reason",
            "notes",
            "occurred_at_utc",
            "prev_event_hash",
            "event_hash",
        )
        missing_keys = [k for k in required_fields if k not in raw_event]
        if missing_keys:
            errors.append(
                f"Event at position {idx} is missing required field(s): {', '.join(missing_keys)}."
            )
            continue

        payload = build_canonical_event_payload(
            schema_version=raw_event["schema_version"],
            evidence_id=raw_event["evidence_id"],
            case_id=raw_event["case_id"],
            event_id=raw_event["event_id"],
            sequence_number=raw_event["sequence_number"],
            action=raw_event["action"],
            actor_id=raw_event["actor_id"],
            actor_username=raw_event["actor_username"],
            from_custodian_id=raw_event["from_custodian_id"],
            from_custodian=raw_event["from_custodian"],
            to_custodian_id=raw_event["to_custodian_id"],
            to_custodian=raw_event["to_custodian"],
            transfer_id=raw_event["transfer_id"],
            amends_event_id=raw_event["amends_event_id"],
            location=raw_event["location"],
            reason=raw_event["reason"],
            notes=raw_event["notes"],
            occurred_at_utc=raw_event["occurred_at_utc"],
            prev_event_hash=raw_event["prev_event_hash"],
        )
        recomputed = compute_custody_event_hash(payload)
        stored_hash = raw_event["event_hash"]
        if not isinstance(stored_hash, str) or not hmac.compare_digest(recomputed, stored_hash):
            errors.append(
                f"Payload hash mismatch at sequence {seq} (position {idx}): "
                f"event record was altered."
            )
            prev_hash = stored_hash if isinstance(stored_hash, str) else recomputed
        else:
            prev_hash = recomputed

    actual_count = len(events)
    computed_head = prev_hash

    if expected_count is not None and actual_count != expected_count:
        errors.append(
            f"Event count mismatch: chain has {actual_count} event(s), expected {expected_count}."
        )

    if expected_head_hash is not None and not hmac.compare_digest(
        computed_head, expected_head_hash
    ):
        errors.append(
            "Chain head hash mismatch: chain head does not match the expected head hash."
        )

    return ChainVerificationReport(
        valid=len(errors) == 0,
        evidence_id=evidence_id,
        event_count=actual_count,
        computed_head_hash=computed_head,
        errors=errors,
    )
