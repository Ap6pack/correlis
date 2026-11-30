"""operator OIDC identity links and browser sessions

Revision ID: 0013_operator_sessions
Revises: 0012_operator_identity
Create Date: 2026-11-30 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0013_operator_sessions"
down_revision = "0012_operator_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "operator_oidc_identities",
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(256), nullable=False),
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("linked_by", sa.String(128), nullable=False),
        sa.Column("linked_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["operator_id"], ["operators.operator_id"]),
        sa.PrimaryKeyConstraint("issuer", "subject"),
    )
    op.create_index(
        "ix_operator_oidc_identities_operator", "operator_oidc_identities", ["operator_id"]
    )
    op.create_table(
        "operator_sessions",
        sa.Column("session_id", sa.String(36), nullable=False),
        sa.Column("operator_id", sa.String(128), nullable=False),
        sa.Column("token_version", sa.String(16), nullable=False),
        sa.Column("secret_digest", sa.String(64), nullable=False),
        sa.Column("oidc_issuer", sa.String(512), nullable=True),
        sa.Column("oidc_subject", sa.String(256), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["operator_id"], ["operators.operator_id"]),
        sa.PrimaryKeyConstraint("session_id"),
    )
    op.create_index("ix_operator_sessions_operator", "operator_sessions", ["operator_id"])
    op.create_index("ix_operator_sessions_expires_at", "operator_sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_operator_sessions_expires_at", table_name="operator_sessions")
    op.drop_index("ix_operator_sessions_operator", table_name="operator_sessions")
    op.drop_table("operator_sessions")
    op.drop_index("ix_operator_oidc_identities_operator", table_name="operator_oidc_identities")
    op.drop_table("operator_oidc_identities")
