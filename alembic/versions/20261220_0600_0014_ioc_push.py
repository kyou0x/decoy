# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""ioc push

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-20 06:00:00+00:00

Integrations can receive IOC changes: `iocs.state_changed_at` marks what to send, and each
integration keeps a delivery cursor.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "iocs",
        sa.Column(
            "state_changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.execute("UPDATE iocs SET state_changed_at = COALESCE(revoked_at, created_at)")
    op.create_index(
        "ix_iocs_workspace_state_changed", "iocs", ["workspace_id", "state_changed_at", "id"]
    )
    op.add_column(
        "integrations",
        sa.Column("send_iocs", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column(
        "integrations",
        sa.Column("ioc_min_confidence", sa.Integer(), server_default=sa.text("60"), nullable=False),
    )
    op.add_column(
        "integrations", sa.Column("ioc_cursor_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("integrations", sa.Column("ioc_cursor_id", sa.UUID(), nullable=True))


def downgrade() -> None:
    op.drop_column("integrations", "ioc_cursor_id")
    op.drop_column("integrations", "ioc_cursor_at")
    op.drop_column("integrations", "ioc_min_confidence")
    op.drop_column("integrations", "send_iocs")
    op.drop_index("ix_iocs_workspace_state_changed", table_name="iocs")
    op.drop_column("iocs", "state_changed_at")
