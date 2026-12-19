# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""dns sensor

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-22 03:00:00+00:00

Authoritative DNS sensor: sensor kind `dns`, event action `dns.query` and the per-workspace
decoy zone (`workspaces.dns_zone`, empty = DNS canaries off).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0019"
down_revision: str | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TYPE sensor_kind ADD VALUE IF NOT EXISTS 'dns'")
    op.execute("ALTER TYPE event_action ADD VALUE IF NOT EXISTS 'dns.query'")
    op.add_column(
        "workspaces",
        sa.Column("dns_zone", sa.String(length=253), server_default="", nullable=False),
    )


def _drop_value(type_name: str, table: str, column: str, value: str) -> None:
    """PostgreSQL cannot drop an enum value: rebuild the type without it (keeping the
    labels other revisions added, in order)."""
    values = op.get_bind().scalars(sa.text(f"SELECT unnest(enum_range(NULL::{type_name}))::text"))
    labels = ", ".join(f"'{v}'" for v in values if v != value)
    op.execute(f"ALTER TYPE {type_name} RENAME TO {type_name}_old")
    op.execute(f"CREATE TYPE {type_name} AS ENUM ({labels})")
    op.execute(
        f"ALTER TABLE {table} ALTER COLUMN {column} TYPE {type_name}"
        f" USING {column}::text::{type_name}"
    )
    op.execute(f"DROP TYPE {type_name}_old")


def downgrade() -> None:
    op.drop_column("workspaces", "dns_zone")
    op.execute("DELETE FROM events WHERE action = 'dns.query'")
    _drop_value("event_action", "events", "action", "dns.query")
    op.execute("DELETE FROM sensors WHERE kind = 'dns'")
    _drop_value("sensor_kind", "sensors", "kind", "dns")
