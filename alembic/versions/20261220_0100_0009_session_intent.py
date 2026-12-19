# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""session intent and background noise

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-20 01:00:00+00:00

Sessions get an intent stage (recon, access, abuse) with its reasons, and the
classification enum gains `background_noise` for internet research scanners.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_INTENT = postgresql.ENUM("recon", "access", "abuse", name="intent_stage", create_type=False)


def upgrade() -> None:
    op.execute("ALTER TYPE classification ADD VALUE IF NOT EXISTS 'background_noise'")
    _INTENT.create(op.get_bind(), checkfirst=True)
    op.add_column("sessions", sa.Column("intent", _INTENT, nullable=True))
    op.add_column(
        "sessions",
        sa.Column("intent_detail", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("sessions", "intent_detail")
    op.drop_column("sessions", "intent")
    _INTENT.drop(op.get_bind(), checkfirst=True)
    # PostgreSQL cannot drop an enum value: rebuild the type without it.
    op.execute(
        "UPDATE sessions SET classification = 'unknown' WHERE classification = 'background_noise'"
    )
    op.execute("ALTER TABLE sessions ALTER COLUMN classification DROP DEFAULT")
    op.execute("ALTER TYPE classification RENAME TO classification_old")
    op.execute("CREATE TYPE classification AS ENUM ('human', 'script', 'ai_agent', 'unknown')")
    op.execute(
        "ALTER TABLE sessions ALTER COLUMN classification TYPE classification"
        " USING classification::text::classification"
    )
    op.execute("ALTER TABLE sessions ALTER COLUMN classification SET DEFAULT 'unknown'")
    op.execute("DROP TYPE classification_old")
