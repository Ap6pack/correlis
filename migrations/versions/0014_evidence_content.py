"""immutable evidence content records and operator access events

Revision ID: 0014_evidence_content
Revises: 0013_operator_sessions
Create Date: 2026-11-30 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0014_evidence_content"
down_revision = "0013_operator_sessions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "evidence_contents",
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("media_type", sa.String(128), nullable=False),
        sa.Column("collector_id", sa.String(128), nullable=True),
        sa.Column("stored_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "sha256"),
        sa.CheckConstraint("size_bytes >= 0", name="ck_evidence_contents_size"),
    )
    op.create_table(
        "evidence_content_access_events",
        sa.Column("event_id", sa.String(36), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("evidence_id", sa.String(128), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("credential_id", sa.String(36), nullable=False),
        sa.Column("request_id", sa.String(128), nullable=True),
        sa.Column("accessed_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index(
        "ix_evidence_content_access_tenant_time",
        "evidence_content_access_events",
        ["tenant_id", "accessed_at"],
    )
    op.create_index(
        "ix_evidence_content_access_evidence",
        "evidence_content_access_events",
        ["tenant_id", "evidence_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_evidence_content_access_evidence", table_name="evidence_content_access_events"
    )
    op.drop_index(
        "ix_evidence_content_access_tenant_time", table_name="evidence_content_access_events"
    )
    op.drop_table("evidence_content_access_events")
    op.drop_table("evidence_contents")
