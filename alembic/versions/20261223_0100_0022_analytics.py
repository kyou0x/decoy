# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""analytics

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-23 01:00:00+00:00

Analytics plane: patient-zero retro-hunts (`hunts`, `hunt_hits`), telemetry detector
findings (`analytics_findings`) and the `analytics` alert source.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0022"
down_revision: str | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TRIGGER = postgresql.ENUM(
    "decoy_touch", "dns_canary", "manual", name="hunt_trigger", create_type=False
)
_STATUS = postgresql.ENUM(
    "queued", "running", "done", "failed", name="hunt_status", create_type=False
)
_KIND = postgresql.ENUM(
    "src_ip", "canary", "decoy_host", "ja4", "ja4h", "user_agent",
    name="indicator_kind", create_type=False,
)  # fmt: skip
_DETECTOR = postgresql.ENUM(
    "window_rule", "baseline", "isolation_forest", "supervised",
    name="detector_kind", create_type=False,
)  # fmt: skip
_SEVERITY = postgresql.ENUM(name="severity", create_type=False)


def _base() -> list[sa.Column]:
    return [
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
    ]  # fmt: skip


def upgrade() -> None:
    op.execute("ALTER TYPE alert_source ADD VALUE IF NOT EXISTS 'analytics'")
    bind = op.get_bind()
    for enum in (_TRIGGER, _STATUS, _KIND, _DETECTOR):
        enum.create(bind, checkfirst=True)
    op.create_table(
        "hunts",
        *_base(),
        sa.Column("session_id", sa.UUID(), nullable=True),
        sa.Column("trigger", _TRIGGER, nullable=False),
        sa.Column("status", _STATUS, server_default="queued", nullable=False),
        sa.Column("indicators", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("indicators_digest", sa.String(length=64), nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=True),
        sa.Column("queued_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("hit_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("truncated", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("patient_zero_host", sa.String(length=255), nullable=True),
        sa.Column("patient_zero_first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "session_id", name="uq_hunts_workspace_session"),
    )  # fmt: skip
    op.create_index(
        "ix_hunts_workspace_created",
        "hunts",
        ["workspace_id", sa.literal_column("created_at DESC")],
    )
    op.create_index(
        "ix_hunts_queue", "hunts", ["queued_at"], postgresql_where=sa.text("status = 'queued'")
    )
    op.create_table(
        "hunt_hits",
        *_base(),
        sa.Column("hunt_id", sa.UUID(), nullable=False),
        sa.Column("host_ip", sa.String(length=64), server_default="", nullable=False),
        sa.Column("hostname", sa.String(length=255), server_default="", nullable=False),
        sa.Column("internal", sa.Boolean(), nullable=False),
        sa.Column("candidate_rank", sa.Integer(), nullable=True),
        sa.Column("indicator_kind", _KIND, nullable=False),
        sa.Column("indicator", sa.String(length=512), nullable=False),
        sa.Column("telemetry", sa.String(length=32), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False),
        sa.Column("detail", sa.Text(), server_default="", nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["hunt_id"], ["hunts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )  # fmt: skip
    op.create_index("ix_hunt_hits_hunt_first_seen", "hunt_hits", ["hunt_id", "first_seen_at"])
    op.create_table(
        "analytics_findings",
        *_base(),
        sa.Column("alert_id", sa.UUID(), nullable=True),
        sa.Column("detector", _DETECTOR, nullable=False),
        sa.Column("key", sa.String(length=128), nullable=False),
        sa.Column("dedup_key", sa.String(length=255), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=False),
        sa.Column("hostname", sa.String(length=255), server_default="", nullable=False),
        sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("severity", _SEVERITY, nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("explanation", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "dedup_key", name="uq_analytics_findings_dedup"),
    )  # fmt: skip
    op.create_index(
        "ix_analytics_findings_workspace_created",
        "analytics_findings",
        ["workspace_id", sa.literal_column("created_at DESC")],
    )
    op.create_index(
        "ix_analytics_findings_workspace_host", "analytics_findings", ["workspace_id", "host"]
    )


def downgrade() -> None:
    op.drop_index("ix_analytics_findings_workspace_host", table_name="analytics_findings")
    op.drop_index("ix_analytics_findings_workspace_created", table_name="analytics_findings")
    op.drop_table("analytics_findings")
    op.drop_index("ix_hunt_hits_hunt_first_seen", table_name="hunt_hits")
    op.drop_table("hunt_hits")
    op.drop_index("ix_hunts_queue", table_name="hunts")
    op.drop_index("ix_hunts_workspace_created", table_name="hunts")
    op.drop_table("hunts")
    bind = op.get_bind()
    for enum in (_DETECTOR, _KIND, _STATUS, _TRIGGER):
        enum.drop(bind, checkfirst=True)
    # PostgreSQL cannot drop an enum value: rebuild the type without it.
    op.execute("DELETE FROM alerts WHERE source = 'analytics'")
    op.execute("ALTER TYPE alert_source RENAME TO alert_source_old")
    op.execute("CREATE TYPE alert_source AS ENUM ('rule', 'score_threshold')")
    op.execute(
        "ALTER TABLE alerts ALTER COLUMN source TYPE alert_source USING source::text::alert_source"
    )
    op.execute("DROP TYPE alert_source_old")
