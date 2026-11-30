"""audit of tenant grant changes made through the admin API

Revision ID: 0016_operator_grant_events
Revises: 0015_attack_scene_withdrawal
Create Date: 2026-11-30 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0016_operator_grant_events"
down_revision = "0015_attack_scene_withdrawal"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "operator_grant_events",
        sa.Column("event_id", sa.String(length=36), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("operator_id", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("from_role", sa.String(length=32), nullable=True),
        sa.Column("to_role", sa.String(length=32), nullable=True),
        sa.Column("actor_operator_id", sa.String(length=128), nullable=False),
        sa.Column("actor_credential_id", sa.String(length=64), nullable=True),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "action IN ('granted', 'role_changed', 'revoked')",
            name="ck_operator_grant_events_action",
        ),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index(
        "ix_operator_grant_events_tenant_time",
        "operator_grant_events",
        ["tenant_id", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_operator_grant_events_tenant_time", table_name="operator_grant_events")
    op.drop_table("operator_grant_events")
