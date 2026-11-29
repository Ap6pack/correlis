"""operator identity, tenant grants, credentials, and audit events

Revision ID: 0012_operator_identity
Revises: 0011_attack_scene_config
Create Date: 2026-11-29 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0012_operator_identity"
down_revision = "0011_attack_scene_config"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "operators",
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("display_name", sa.String(256), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_authenticated_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("operator_id"),
        sa.CheckConstraint("status IN ('enabled', 'disabled')", name="ck_operators_status"),
    )
    op.create_table(
        "operator_tenant_grants",
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("tenant_id", sa.String(128), nullable=False),
        sa.Column("role", sa.String(32), nullable=False),
        sa.Column("granted_by", sa.String(128), nullable=False),
        sa.Column("granted_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["operator_id"], ["operators.operator_id"]),
        sa.PrimaryKeyConstraint("operator_id", "tenant_id"),
        sa.CheckConstraint(
            "role IN ('viewer', 'analyst', 'admin')", name="ck_operator_tenant_grants_role"
        ),
    )
    op.create_index(
        "ix_operator_tenant_grants_tenant",
        "operator_tenant_grants",
        ["tenant_id", "operator_id"],
    )
    op.create_table(
        "operator_credentials",
        sa.Column("credential_id", sa.String(36), nullable=False),
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("name", sa.String(256), nullable=False),
        sa.Column("token_version", sa.String(16), nullable=False),
        sa.Column("secret_digest", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["operator_id"], ["operators.operator_id"]),
        sa.PrimaryKeyConstraint("credential_id"),
    )
    op.create_index("ix_operator_credentials_operator", "operator_credentials", ["operator_id"])
    op.create_index("ix_operator_credentials_expires_at", "operator_credentials", ["expires_at"])
    op.create_table(
        "operator_auth_events",
        sa.Column("event_id", sa.String(36), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_kind", sa.String(32), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("reason_code", sa.String(64), nullable=False),
        sa.Column("operator_id", sa.String(128), nullable=True),
        sa.Column("credential_id", sa.String(36), nullable=True),
        sa.Column("tenant_id", sa.String(128), nullable=True),
        sa.Column("required_role", sa.String(32), nullable=True),
        sa.Column("request_id", sa.String(128), nullable=True),
        sa.Column("request_method", sa.String(16), nullable=False),
        sa.Column("request_path", sa.String(2048), nullable=False),
        sa.PrimaryKeyConstraint("event_id"),
    )
    op.create_index("ix_operator_auth_events_occurred_at", "operator_auth_events", ["occurred_at"])
    op.create_index(
        "ix_operator_auth_events_operator_occurred",
        "operator_auth_events",
        ["operator_id", "occurred_at"],
    )
    op.create_index(
        "ix_operator_auth_events_tenant_occurred",
        "operator_auth_events",
        ["tenant_id", "occurred_at"],
    )
    op.create_index(
        "ix_operator_auth_events_outcome_occurred",
        "operator_auth_events",
        ["outcome", "occurred_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_operator_auth_events_outcome_occurred", table_name="operator_auth_events")
    op.drop_index("ix_operator_auth_events_tenant_occurred", table_name="operator_auth_events")
    op.drop_index("ix_operator_auth_events_operator_occurred", table_name="operator_auth_events")
    op.drop_index("ix_operator_auth_events_occurred_at", table_name="operator_auth_events")
    op.drop_table("operator_auth_events")
    op.drop_index("ix_operator_credentials_expires_at", table_name="operator_credentials")
    op.drop_index("ix_operator_credentials_operator", table_name="operator_credentials")
    op.drop_table("operator_credentials")
    op.drop_index("ix_operator_tenant_grants_tenant", table_name="operator_tenant_grants")
    op.drop_table("operator_tenant_grants")
    op.drop_table("operators")
