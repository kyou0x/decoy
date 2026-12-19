# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""events unprocessed index

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-18 20:00:00+00:00

Partial index for the engine's redelivery sweep (events not yet sessionized).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "ix_events_unprocessed",
        "events",
        ["received_at"],
        unique=False,
        postgresql_where=sa.text("session_id IS NULL"),
    )


def downgrade() -> None:
    op.drop_index(
        "ix_events_unprocessed",
        table_name="events",
        postgresql_where=sa.text("session_id IS NULL"),
    )
