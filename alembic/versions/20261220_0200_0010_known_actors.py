# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""known actors

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-20 02:00:00+00:00

Known actors (internal automation, authorized testers) with a suppress, downgrade or tag
policy. Alerts record the policy applied, and `alert_status` gains `suppressed`.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_POLICY = postgresql.ENUM("suppress", "downgrade", "tag", name="actor_policy", create_type=False)
_SEVERITY = postgresql.ENUM(name="severity", create_type=False)


def upgrade() -> None:
    op.execute("ALTER TYPE alert_status ADD VALUE IF NOT EXISTS 'suppressed'")
    _POLICY.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "known_actors",
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("description", sa.Text(), server_default="", nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("policy", _POLICY, nullable=False),
        sa.Column("match", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("attestation_key_id", sa.String(length=32), nullable=True),
        sa.Column("attestation_secret", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.UUID(), nullable=True),
        sa.Column("last_matched_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("attestation_key_id"),
        sa.UniqueConstraint("workspace_id", "name", name="uq_known_actors_workspace_name"),
    )
    for table in ("sessions", "alerts"):
        op.add_column(table, sa.Column("known_actor_id", sa.UUID(), nullable=True))
        op.create_foreign_key(
            f"{table}_known_actor_id_fkey",
            table,
            "known_actors",
            ["known_actor_id"],
            ["id"],
            ondelete="SET NULL",
        )
        op.create_index(op.f(f"ix_{table}_known_actor_id"), table, ["known_actor_id"])
    op.add_column("alerts", sa.Column("policy", _POLICY, nullable=True))
    op.add_column("alerts", sa.Column("original_severity", _SEVERITY, nullable=True))


def downgrade() -> None:
    op.drop_column("alerts", "original_severity")
    op.drop_column("alerts", "policy")
    for table in ("alerts", "sessions"):
        op.drop_index(op.f(f"ix_{table}_known_actor_id"), table_name=table)
        op.drop_constraint(f"{table}_known_actor_id_fkey", table, type_="foreignkey")
        op.drop_column(table, "known_actor_id")
    op.drop_table("known_actors")
    _POLICY.drop(op.get_bind(), checkfirst=True)
    # PostgreSQL cannot drop an enum value: rebuild the type without it.
    op.execute("UPDATE alerts SET status = 'open' WHERE status = 'suppressed'")
    op.execute("ALTER TABLE alerts ALTER COLUMN status DROP DEFAULT")
    op.execute("ALTER TYPE alert_status RENAME TO alert_status_old")
    op.execute(
        "CREATE TYPE alert_status AS ENUM ('open', 'acknowledged', 'resolved', 'false_positive')"
    )
    op.execute(
        "ALTER TABLE alerts ALTER COLUMN status TYPE alert_status USING status::text::alert_status"
    )
    op.execute("ALTER TABLE alerts ALTER COLUMN status SET DEFAULT 'open'")
    op.execute("DROP TYPE alert_status_old")
