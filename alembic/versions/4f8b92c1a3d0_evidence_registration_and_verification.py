"""evidence_registration_and_verification

Revision ID: 4f8b92c1a3d0
Revises: 0dc3d24543bf
Create Date: 2026-12-08 00:00:00.000000
"""
from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "4f8b92c1a3d0"
down_revision: Union[str, Sequence[str], None] = "0dc3d24543bf"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "ingested_at",
                sa.DateTime(timezone=True),
                nullable=False,
                server_default=sa.text("CURRENT_TIMESTAMP"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "collection_time_raw",
                sa.String(length=64),
                nullable=False,
                server_default="1970-01-01T00:00:00+00:00",
            )
        )
        batch_op.add_column(
            sa.Column(
                "collection_timezone",
                sa.String(length=64),
                nullable=False,
                server_default="UTC",
            )
        )
        batch_op.add_column(
            sa.Column(
                "collection_source",
                sa.String(length=255),
                nullable=False,
                server_default="unspecified",
            )
        )
        batch_op.add_column(
            sa.Column(
                "current_custodian",
                sa.String(length=120),
                nullable=False,
                server_default="unspecified",
            )
        )
        batch_op.create_index(batch_op.f("ix_evidence_sha256_hex"), ["sha256_hex"], unique=False)
        batch_op.create_check_constraint(
            "collection_time_raw_non_empty",
            "length(trim(collection_time_raw)) >= 1",
        )
        batch_op.create_check_constraint(
            "collection_timezone_non_empty",
            "length(trim(collection_timezone)) >= 1",
        )
        batch_op.create_check_constraint(
            "collection_source_non_empty",
            "length(trim(collection_source)) >= 1",
        )
        batch_op.create_check_constraint(
            "current_custodian_non_empty",
            "length(trim(current_custodian)) >= 1",
        )

    with op.batch_alter_table("verification_results", schema=None) as batch_op:
        batch_op.drop_constraint("verification_status_valid", type_="check")
        batch_op.create_check_constraint(
            "verification_status_valid",
            "status IN ('MATCH', 'MISMATCH', 'MISSING', 'ERROR')",
        )


def downgrade() -> None:
    with op.batch_alter_table("verification_results", schema=None) as batch_op:
        batch_op.drop_constraint("verification_status_valid", type_="check")
        batch_op.create_check_constraint(
            "verification_status_valid",
            "status IN ('matched', 'mismatch', 'missing_file', 'error')",
        )

    with op.batch_alter_table("evidence", schema=None) as batch_op:
        batch_op.drop_constraint("current_custodian_non_empty", type_="check")
        batch_op.drop_constraint("collection_source_non_empty", type_="check")
        batch_op.drop_constraint("collection_timezone_non_empty", type_="check")
        batch_op.drop_constraint("collection_time_raw_non_empty", type_="check")
        batch_op.drop_index(batch_op.f("ix_evidence_sha256_hex"))
        batch_op.drop_column("current_custodian")
        batch_op.drop_column("collection_source")
        batch_op.drop_column("collection_timezone")
        batch_op.drop_column("collection_time_raw")
        batch_op.drop_column("ingested_at")
