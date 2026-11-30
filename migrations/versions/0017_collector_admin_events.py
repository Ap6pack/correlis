"""audit of collector changes made through the tenant admin API

Revision ID: 0017_collector_admin_events
Revises: 0016_operator_grant_events
Create Date: 2026-11-30 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0017_collector_admin_events"
down_revision = "0016_operator_grant_events"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "collector_admin_events",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("collector_id", sa.String(length=128), nullable=False),
        sa.Column("credential_id", sa.String(length=36), nullable=True),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("actor_operator_id", sa.String(length=128), nullable=False),
        sa.Column("actor_credential_id", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "action IN ('credential_revoked', 'collector_disabled', 'collector_enabled')",
            name="ck_collector_admin_events_action",
        ),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index(
        "ix_collector_admin_events_tenant_time",
        "collector_admin_events",
        ["tenant_id", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_collector_admin_events_tenant_time", table_name="collector_admin_events")
    op.drop_table("collector_admin_events")
