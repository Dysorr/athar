from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from sqlalchemy import CheckConstraint, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, UTCDateTime, new_uuid, utc_now
from app.services.custody_chain import CUSTODY_CHAIN_SCHEMA_VERSION, GENESIS_PREV_HASH


class CustodyAction(StrEnum):
    REGISTERED = "registered"
    TRANSFER_REQUESTED = "transfer_requested"
    TRANSFER_ACCEPTED = "transfer_accepted"
    TRANSFER_DECLINED = "transfer_declined"
    TRANSFER_CANCELLED = "transfer_cancelled"
    ADMIN_OVERRIDE = "admin_override"
    AMENDMENT = "amendment"
    NOTE = "note"


class TransferStatus(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    DECLINED = "declined"
    CANCELLED = "cancelled"
    SUPERSEDED = "superseded"


class VerificationStatus(StrEnum):
    MATCH = "MATCH"
    MISMATCH = "MISMATCH"
    MISSING = "MISSING"
    ERROR = "ERROR"


class Evidence(Base):
    """Registered digital evidence item stored as inert bytes in private data storage.

    User-supplied collection facts (collection_time_raw, collection_timezone,
    collection_source, current_custodian, original_filename, content_type) are stored
    separately from server-observed facts (id, size_bytes, sha256_hex, ingested_at).
    """

    __tablename__ = "evidence"
    __table_args__ = (
        UniqueConstraint("case_id", "evidence_number", name="case_evidence_number_unique"),
        CheckConstraint("length(trim(evidence_number)) >= 1", name="evidence_number_non_empty"),
        CheckConstraint("length(trim(title)) >= 1", name="evidence_title_non_empty"),
        CheckConstraint(
            "length(trim(original_filename)) >= 1", name="original_filename_non_empty"
        ),
        CheckConstraint("length(trim(stored_relpath)) >= 1", name="stored_relpath_non_empty"),
        CheckConstraint("size_bytes >= 0", name="size_bytes_non_negative"),
        CheckConstraint("length(sha256_hex) = 64", name="sha256_hex_len"),
        CheckConstraint(
            "length(trim(collection_time_raw)) >= 1", name="collection_time_raw_non_empty"
        ),
        CheckConstraint(
            "length(trim(collection_timezone)) >= 1", name="collection_timezone_non_empty"
        ),
        CheckConstraint(
            "length(trim(collection_source)) >= 1", name="collection_source_non_empty"
        ),
        CheckConstraint(
            "length(trim(current_custodian)) >= 1", name="current_custodian_non_empty"
        ),
        CheckConstraint("custody_version >= 0", name="custody_version_non_negative"),
        CheckConstraint("chain_event_count >= 0", name="chain_event_count_non_negative"),
        CheckConstraint("length(chain_head_hash) = 64", name="chain_head_hash_len"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_number: Mapped[str] = mapped_column(String(64), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # Untrusted display metadata supplied with the upload (never used as filesystem paths)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    content_type: Mapped[str] = mapped_column(
        String(128), nullable=False, default="application/octet-stream"
    )

    # Server-observed immutable facts
    stored_relpath: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hex: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)

    # User-supplied collection facts (not independently verified by the server)
    collection_time_raw: Mapped[str] = mapped_column(String(64), nullable=False)
    collection_timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    collection_source: Mapped[str] = mapped_column(String(255), nullable=False)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    collected_by_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )

    # Lab-recorded custodianship & per-evidence hash-chain head state
    current_custodian: Mapped[str] = mapped_column(String(120), nullable=False)
    current_custodian_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    custody_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chain_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    chain_head_hash: Mapped[str] = mapped_column(
        String(64), nullable=False, default=GENESIS_PREV_HASH
    )

    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)


class CustodyTransfer(Base):
    """Explicit custody transfer request requiring recipient acceptance or decline."""

    __tablename__ = "custody_transfers"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending', 'accepted', 'declined', 'cancelled', 'superseded')",
            name="transfer_status_valid",
        ),
        CheckConstraint("from_user_id != to_user_id", name="transfer_no_self_transfer"),
        CheckConstraint("version >= 1", name="transfer_version_positive"),
        Index(
            "uq_custody_transfers_one_pending_per_evidence",
            "evidence_id",
            unique=True,
            sqlite_where=text("status = 'pending'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    from_user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    to_user_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=TransferStatus.PENDING.value
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    request_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    response_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    resolved_by_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )


class CustodyEvent(Base):
    """Append-only tamper-evident chain-of-custody ledger entry for an evidence item."""

    __tablename__ = "custody_events"
    __table_args__ = (
        UniqueConstraint("evidence_id", "sequence_number", name="evidence_sequence_unique"),
        CheckConstraint(
            "action IN ("
            "'registered', 'transfer_requested', 'transfer_accepted', "
            "'transfer_declined', 'transfer_cancelled', 'admin_override', 'amendment', 'note'"
            ")",
            name="custody_action_valid",
        ),
        CheckConstraint("sequence_number >= 1", name="sequence_number_positive"),
        CheckConstraint("schema_version >= 1", name="schema_version_positive"),
        CheckConstraint("length(prev_event_hash) = 64", name="prev_event_hash_len"),
        CheckConstraint("length(event_hash) = 64", name="event_hash_len"),
        CheckConstraint("length(trim(actor_username)) >= 1", name="actor_username_non_empty"),
        CheckConstraint("length(trim(occurred_at_iso)) >= 20", name="occurred_at_iso_non_empty"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    schema_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=CUSTODY_CHAIN_SCHEMA_VERSION
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    from_custodian_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    from_custodian: Mapped[str | None] = mapped_column(String(120), nullable=True)
    to_custodian_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=True,
    )
    to_custodian: Mapped[str | None] = mapped_column(String(120), nullable=True)
    transfer_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("custody_transfers.id", ondelete="RESTRICT"),
        nullable=True,
    )
    amends_event_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("custody_events.id", ondelete="RESTRICT"),
        nullable=True,
    )
    location: Mapped[str | None] = mapped_column(String(200), nullable=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
    occurred_at_iso: Mapped[str] = mapped_column(String(32), nullable=False)
    prev_event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)


class VerificationResult(Base):
    """Recorded cryptographic integrity verification check for an evidence item."""

    __tablename__ = "verification_results"
    __table_args__ = (
        CheckConstraint(
            "status IN ('MATCH', 'MISMATCH', 'MISSING', 'ERROR')",
            name="verification_status_valid",
        ),
        CheckConstraint("length(expected_sha256) = 64", name="expected_sha256_len"),
        CheckConstraint(
            "actual_sha256 IS NULL OR length(actual_sha256) = 64",
            name="actual_sha256_len",
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    case_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("cases.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    evidence_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("evidence.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    verified_by_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    expected_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    actual_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    verified_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utc_now)
