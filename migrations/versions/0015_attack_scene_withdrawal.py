"""attack scene withdrawal when an analyst disputes the scene root

Revision ID: 0015_attack_scene_withdrawal
Revises: 0014_evidence_content
Create Date: 2026-11-30 00:00:00.000000
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015_attack_scene_withdrawal"
down_revision = "0014_evidence_content"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("attack_scenes") as batch:
        batch.add_column(sa.Column("withdrawn_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("withdrawn_reason", sa.String(length=64), nullable=True))
        batch.create_check_constraint(
            "ck_attack_scenes_withdrawal",
            "(withdrawn_at IS NULL AND withdrawn_reason IS NULL) "
            "OR (withdrawn_at IS NOT NULL AND length(trim(withdrawn_reason)) > 0)",
        )


def downgrade() -> None:
    with op.batch_alter_table("attack_scenes") as batch:
        batch.drop_constraint("ck_attack_scenes_withdrawal", type_="check")
        batch.drop_column("withdrawn_reason")
        batch.drop_column("withdrawn_at")
