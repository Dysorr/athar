"""custody_workflow_and_hash_chain

Revision ID: 9c2e41d7b801
Revises: 4f8b92c1a3d0
Create Date: 2026-12-08 01:00:00.000000
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "9c2e41d7b801"
down_revision: Union[str, Sequence[str], None] = "4f8b92c1a3d0"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

GENESIS_HASH = "0" * 64


def upgrade() -> None:
    op.create_table(
        "custody_transfers",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("case_id", sa.String(length=36), nullable=False),
        sa.Column("evidence_id", sa.String(length=36), nullable=False),
        sa.Column("from_user_id", sa.String(length=36), nullable=False),
        sa.Column("to_user_id", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("request_notes", sa.Text(), nullable=False),
        sa.Column("response_notes", sa.Text(), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_by_id", sa.String(length=36), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'accepted', 'declined', 'cancelled', 'superseded')",
            name=op.f("ck_custody_transfers_transfer_status_valid"),
        ),
        sa.CheckConstraint(
            "from_user_id != to_user_id",
            name=op.f("ck_custody_transfers_transfer_no_self_transfer"),
        ),
        sa.CheckConstraint(
            "version >= 1",
            name=op.f("ck_custody_transfers_transfer_version_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            name=op.f("fk_custody_transfers_case_id_cases"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.id"],
            name=op.f("fk_custody_transfers_evidence_id_evidence"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["from_user_id"],
            ["users.id"],
            name=op.f("fk_custody_transfers_from_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["to_user_id"],
            ["users.id"],
            name=op.f("fk_custody_transfers_to_user_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["resolved_by_id"],
            ["users.id"],
            name=op.f("fk_custody_transfers_resolved_by_id_users"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_custody_transfers")),
    )
    op.create_index(op.f("ix_custody_transfers_case_id"), "custody_transfers", ["case_id"])
    op.create_index(op.f("ix_custody_transfers_evidence_id"), "custody_transfers", ["evidence_id"])
    op.create_index(op.f("ix_custody_transfers_from_user_id"), "custody_transfers", ["from_user_id"])
    op.create_index(op.f("ix_custody_transfers_to_user_id"), "custody_transfers", ["to_user_id"])
    op.create_index(
        "uq_custody_transfers_one_pending_per_evidence",
        "custody_transfers",
        ["evidence_id"],
        unique=True,
        sqlite_where=sa.text("status = 'pending'"),
    )

    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.add_column(sa.Column("current_custodian_id", sa.String(length=36), nullable=True))
        batch_op.add_column(
            sa.Column("custody_version", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column("chain_event_count", sa.Integer(), nullable=False, server_default="0")
        )
        batch_op.add_column(
            sa.Column(
                "chain_head_hash",
                sa.String(length=64),
                nullable=False,
                server_default=GENESIS_HASH,
            )
        )
        batch_op.create_index(
            batch_op.f("ix_evidence_current_custodian_id"), ["current_custodian_id"], unique=False
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_evidence_current_custodian_id_users"),
            "users",
            ["current_custodian_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_check_constraint(
            "custody_version_non_negative", "custody_version >= 0"
        )
        batch_op.create_check_constraint(
            "chain_event_count_non_negative", "chain_event_count >= 0"
        )
        batch_op.create_check_constraint("chain_head_hash_len", "length(chain_head_hash) = 64")

    with op.batch_alter_table("custody_events", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("sequence_number", sa.Integer(), nullable=False, server_default="1")
        )
        batch_op.add_column(
            sa.Column("schema_version", sa.Integer(), nullable=False, server_default="1")
        )
        batch_op.add_column(
            sa.Column("actor_username", sa.String(length=64), nullable=False, server_default="system")
        )
        batch_op.add_column(sa.Column("from_custodian_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("to_custodian_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("transfer_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("amends_event_id", sa.String(length=36), nullable=True))
        batch_op.add_column(sa.Column("reason", sa.Text(), nullable=False, server_default=""))
        batch_op.add_column(
            sa.Column(
                "occurred_at_iso",
                sa.String(length=32),
                nullable=False,
                server_default="1970-01-01T00:00:00.000000Z",
            )
        )
        batch_op.add_column(
            sa.Column(
                "prev_event_hash",
                sa.String(length=64),
                nullable=False,
                server_default=GENESIS_HASH,
            )
        )
        batch_op.add_column(
            sa.Column(
                "event_hash",
                sa.String(length=64),
                nullable=False,
                server_default=GENESIS_HASH,
            )
        )
        batch_op.drop_constraint("custody_action_valid", type_="check")
        batch_op.create_check_constraint(
            "custody_action_valid",
            "action IN ("
            "'registered', 'transfer_requested', 'transfer_accepted', "
            "'transfer_declined', 'transfer_cancelled', 'admin_override', 'amendment', 'note'"
            ")",
        )
        batch_op.create_unique_constraint(
            "evidence_sequence_unique", ["evidence_id", "sequence_number"]
        )
        batch_op.create_check_constraint("sequence_number_positive", "sequence_number >= 1")
        batch_op.create_check_constraint("schema_version_positive", "schema_version >= 1")
        batch_op.create_check_constraint("prev_event_hash_len", "length(prev_event_hash) = 64")
        batch_op.create_check_constraint("event_hash_len", "length(event_hash) = 64")
        batch_op.create_check_constraint(
            "actor_username_non_empty", "length(trim(actor_username)) >= 1"
        )
        batch_op.create_check_constraint(
            "occurred_at_iso_non_empty", "length(trim(occurred_at_iso)) >= 20"
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_custody_events_from_custodian_id_users"),
            "users",
            ["from_custodian_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_custody_events_to_custodian_id_users"),
            "users",
            ["to_custodian_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_custody_events_transfer_id_custody_transfers"),
            "custody_transfers",
            ["transfer_id"],
            ["id"],
            ondelete="RESTRICT",
        )
        batch_op.create_foreign_key(
            batch_op.f("fk_custody_events_amends_event_id_custody_events"),
            "custody_events",
            ["amends_event_id"],
            ["id"],
            ondelete="RESTRICT",
        )


def downgrade() -> None:
    with op.batch_alter_table("custody_events", schema=None) as batch_op:
        batch_op.drop_constraint(
            batch_op.f("fk_custody_events_amends_event_id_custody_events"), type_="foreignkey"
        )
        batch_op.drop_constraint(
            batch_op.f("fk_custody_events_transfer_id_custody_transfers"), type_="foreignkey"
        )
        batch_op.drop_constraint(
            batch_op.f("fk_custody_events_to_custodian_id_users"), type_="foreignkey"
        )
        batch_op.drop_constraint(
            batch_op.f("fk_custody_events_from_custodian_id_users"), type_="foreignkey"
        )
        batch_op.drop_constraint("occurred_at_iso_non_empty", type_="check")
        batch_op.drop_constraint("actor_username_non_empty", type_="check")
        batch_op.drop_constraint("event_hash_len", type_="check")
        batch_op.drop_constraint("prev_event_hash_len", type_="check")
        batch_op.drop_constraint("schema_version_positive", type_="check")
        batch_op.drop_constraint("sequence_number_positive", type_="check")
        batch_op.drop_constraint("evidence_sequence_unique", type_="unique")
        batch_op.drop_constraint("custody_action_valid", type_="check")
        batch_op.create_check_constraint(
            "custody_action_valid",
            "action IN ('collected', 'transferred', 'examined', 'verified', 'sealed', 'released', 'note')",
        )
        batch_op.drop_column("event_hash")
        batch_op.drop_column("prev_event_hash")
        batch_op.drop_column("occurred_at_iso")
        batch_op.drop_column("reason")
        batch_op.drop_column("amends_event_id")
        batch_op.drop_column("transfer_id")
        batch_op.drop_column("to_custodian_id")
        batch_op.drop_column("from_custodian_id")
        batch_op.drop_column("actor_username")
        batch_op.drop_column("schema_version")
        batch_op.drop_column("sequence_number")

    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.drop_constraint("chain_head_hash_len", type_="check")
        batch_op.drop_constraint("chain_event_count_non_negative", type_="check")
        batch_op.drop_constraint("custody_version_non_negative", type_="check")
        batch_op.drop_constraint(
            batch_op.f("fk_evidence_current_custodian_id_users"), type_="foreignkey"
        )
        batch_op.drop_index(batch_op.f("ix_evidence_current_custodian_id"))
        batch_op.drop_column("chain_head_hash")
        batch_op.drop_column("chain_event_count")
        batch_op.drop_column("custody_version")
        batch_op.drop_column("current_custodian_id")

    op.drop_index("uq_custody_transfers_one_pending_per_evidence", table_name="custody_transfers")
    op.drop_index(op.f("ix_custody_transfers_to_user_id"), table_name="custody_transfers")
    op.drop_index(op.f("ix_custody_transfers_from_user_id"), table_name="custody_transfers")
    op.drop_index(op.f("ix_custody_transfers_evidence_id"), table_name="custody_transfers")
    op.drop_index(op.f("ix_custody_transfers_case_id"), table_name="custody_transfers")
    op.drop_table("custody_transfers")
