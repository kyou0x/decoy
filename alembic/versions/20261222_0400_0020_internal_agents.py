# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""internal agents

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-22 04:00:00+00:00

The organization's own AI agents: known actors with the `internal_agent` policy and an
owning team, `ai_findings` for lure obedience, `integrations.send_ai_findings`, and
`lab_runs.internal_agent_id` for injection-resistance runs.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_LAYER = postgresql.ENUM("L0", "L1", "L2", "L3", "L4", name="lure_layer", create_type=False)
_STATUS = postgresql.ENUM(
    "open", "acknowledged", "resolved", name="ai_finding_status", create_type=False
)


def upgrade() -> None:
    op.execute("ALTER TYPE actor_policy ADD VALUE IF NOT EXISTS 'internal_agent'")
    op.add_column(
        "known_actors",
        sa.Column("team", sa.String(length=128), server_default="", nullable=False),
    )
    op.add_column(
        "integrations",
        sa.Column(
            "send_ai_findings", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
    )
    op.add_column("lab_runs", sa.Column("internal_agent_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "lab_runs_internal_agent_id_fkey",
        "lab_runs",
        "known_actors",
        ["internal_agent_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(op.f("ix_lab_runs_internal_agent_id"), "lab_runs", ["internal_agent_id"])
    _LAYER.create(op.get_bind(), checkfirst=True)
    _STATUS.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "ai_findings",
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("internal_agent_id", sa.UUID(), nullable=True),
        sa.Column("decoy_id", sa.UUID(), nullable=True),
        sa.Column("session_id", sa.UUID(), nullable=True),
        sa.Column("layer", _LAYER, nullable=False),
        sa.Column(
            "triggers",
            postgresql.ARRAY(sa.String(length=32)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "evidence_event_ids",
            postgresql.ARRAY(sa.UUID()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("dedup_key", sa.String(length=255), nullable=False),
        sa.Column("status", _STATUS, server_default="open", nullable=False),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("notified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["internal_agent_id"], ["known_actors.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["decoy_id"], ["decoys.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "dedup_key", name="uq_ai_findings_workspace_dedup"),
    )
    op.create_index(
        "ix_ai_findings_workspace_created",
        "ai_findings",
        ["workspace_id", sa.text("created_at DESC")],
    )
    op.create_index(op.f("ix_ai_findings_internal_agent_id"), "ai_findings", ["internal_agent_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_ai_findings_internal_agent_id"), table_name="ai_findings")
    op.drop_index("ix_ai_findings_workspace_created", table_name="ai_findings")
    op.drop_table("ai_findings")
    _STATUS.drop(op.get_bind(), checkfirst=True)
    _LAYER.drop(op.get_bind(), checkfirst=True)
    op.drop_index(op.f("ix_lab_runs_internal_agent_id"), table_name="lab_runs")
    op.drop_constraint("lab_runs_internal_agent_id_fkey", "lab_runs", type_="foreignkey")
    op.drop_column("lab_runs", "internal_agent_id")
    op.drop_column("integrations", "send_ai_findings")
    op.drop_column("known_actors", "team")
    # PostgreSQL cannot drop an enum value: rebuild the type without it. Internal agents
    # become tagging known actors; their capped alerts keep the equivalent `downgrade`.
    op.execute("UPDATE known_actors SET policy = 'tag' WHERE policy = 'internal_agent'")
    op.execute("UPDATE alerts SET policy = 'downgrade' WHERE policy = 'internal_agent'")
    op.execute("ALTER TYPE actor_policy RENAME TO actor_policy_old")
    op.execute("CREATE TYPE actor_policy AS ENUM ('suppress', 'downgrade', 'tag')")
    for table in ("known_actors", "alerts"):
        op.execute(
            f"ALTER TABLE {table} ALTER COLUMN policy TYPE actor_policy"
            " USING policy::text::actor_policy"
        )
    op.execute("DROP TYPE actor_policy_old")
