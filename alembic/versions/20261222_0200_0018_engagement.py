# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""engagement

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-22 02:00:00+00:00

Per-session engagement strategy (`sessions.engagement_strategy`, `engagement_reason`) and
per-variant lure statistics (`lure_variant_stats`) for the deterministic bandit.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STRATEGY = postgresql.ENUM(
    "observe", "attribute", "burn", name="engagement_strategy", create_type=False
)


def upgrade() -> None:
    _STRATEGY.create(op.get_bind(), checkfirst=True)
    op.add_column("sessions", sa.Column("engagement_strategy", _STRATEGY, nullable=True))
    op.add_column("sessions", sa.Column("engagement_reason", sa.Text(), nullable=True))
    op.create_table(
        "lure_variant_stats",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("layer", sa.String(length=8), nullable=False),
        sa.Column("channel", sa.String(length=64), nullable=False),
        sa.Column("variant", sa.Integer(), nullable=False),
        sa.Column("impressions", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("sessions", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("conversions", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("dwell_ms", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("bytes", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "workspace_id", "layer", "channel", "variant", name="uq_lure_variant_stats_key"
        ),
    )  # fmt: skip


def downgrade() -> None:
    op.drop_table("lure_variant_stats")
    op.drop_column("sessions", "engagement_reason")
    op.drop_column("sessions", "engagement_strategy")
    _STRATEGY.drop(op.get_bind(), checkfirst=True)
