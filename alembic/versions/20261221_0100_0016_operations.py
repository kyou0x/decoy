# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""operations

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-21 01:00:00+00:00

Operation clustering: `operations`, plus `sessions.operation_id` and the dominant JA4H and
User-Agent per session (backfilled from events).
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "operations",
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
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("session_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "src_ips", postgresql.ARRAY(sa.String(length=64)), server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "techniques", postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"), nullable=False,
        ),
        sa.Column("max_malicious", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "evidence", postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"), nullable=False,
        ),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )  # fmt: skip
    op.create_index(
        "ix_operations_workspace_last_seen",
        "operations",
        ["workspace_id", sa.literal_column("last_seen_at DESC")],
    )
    op.add_column("sessions", sa.Column("ja4h", sa.String(length=512), nullable=True))
    op.add_column("sessions", sa.Column("user_agent", sa.Text(), nullable=True))
    op.add_column("sessions", sa.Column("operation_id", sa.UUID(), nullable=True))
    op.create_foreign_key(
        "fk_sessions_operation_id",
        "sessions",
        "operations",
        ["operation_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index("ix_sessions_operation", "sessions", ["operation_id"])
    # Dominant values from the stored events; the engine keeps them current from now on.
    op.execute(
        """
        UPDATE sessions s SET
          user_agent = (
            SELECT mode() WITHIN GROUP (ORDER BY e.user_agent) FROM events e
            WHERE e.session_id = s.id AND coalesce(e.user_agent, '') <> ''
          ),
          ja4h = (
            SELECT mode() WITHIN GROUP (ORDER BY e.request #>> '{fingerprint,ja4h}') FROM events e
            WHERE e.session_id = s.id AND coalesce(e.request #>> '{fingerprint,ja4h}', '') <> ''
          )
        """
    )


def downgrade() -> None:
    op.drop_index("ix_sessions_operation", table_name="sessions")
    op.drop_constraint("fk_sessions_operation_id", "sessions", type_="foreignkey")
    op.drop_column("sessions", "operation_id")
    op.drop_column("sessions", "user_agent")
    op.drop_column("sessions", "ja4h")
    op.drop_index("ix_operations_workspace_last_seen", table_name="operations")
    op.drop_table("operations")
