# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""events survive sensor deletion

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-19 04:00:00+00:00

Deleting a sensor used to cascade to every event it reported, destroying evidence.
`events.sensor_id` becomes nullable with `ON DELETE SET NULL`.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("events", "sensor_id", nullable=True)
    op.drop_constraint("events_sensor_id_fkey", "events", type_="foreignkey")
    op.create_foreign_key(
        "events_sensor_id_fkey", "events", "sensors", ["sensor_id"], ["id"], ondelete="SET NULL"
    )


def downgrade() -> None:
    # Events of deleted sensors cannot satisfy NOT NULL again; drop them, as the old
    # cascade would have.
    op.execute("DELETE FROM events WHERE sensor_id IS NULL")
    op.drop_constraint("events_sensor_id_fkey", "events", type_="foreignkey")
    op.create_foreign_key(
        "events_sensor_id_fkey", "events", "sensors", ["sensor_id"], ["id"], ondelete="CASCADE"
    )
    op.alter_column("events", "sensor_id", nullable=False)
