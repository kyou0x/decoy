# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""honeynet

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-22 05:00:00+00:00

High-interaction honeynet: preflight runs, per-attacker cells, host telemetry events
(protocol `host`, actions `process.exec`, `file.read`, `net.flow`) and the `honeynet`
sensor kind of the telemetry forwarder.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0021"
down_revision: str | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_STATUS = postgresql.ENUM(
    "starting", "running", "stopped", "failed", name="honeynet_cell_status", create_type=False
)

# (enum type, added values, columns typed by it)
_ADDED: list[tuple[str, tuple[str, ...], tuple[tuple[str, str], ...]]] = [
    ("protocol", ("host",), (("events", "protocol"),)),
    ("event_action", ("process.exec", "file.read", "net.flow"), (("events", "action"),)),
    ("sensor_kind", ("honeynet",), (("sensors", "kind"),)),
]


def _base() -> list[sa.Column]:
    return [
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"),
            nullable=False,
        ),
    ]  # fmt: skip


def upgrade() -> None:
    for type_name, values, _ in _ADDED:
        for value in values:
            op.execute(f"ALTER TYPE {type_name} ADD VALUE IF NOT EXISTS '{value}'")
    _STATUS.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "honeynet_preflights",
        *_base(),
        sa.Column("config_hash", sa.String(length=64), nullable=False),
        sa.Column("passed", sa.Boolean(), nullable=False),
        sa.Column(
            "checks", postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"), nullable=False,
        ),
        sa.Column("runtime_host", sa.String(length=255), server_default="", nullable=False),
        sa.Column("triggered_by", sa.String(length=32), server_default="cli", nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )  # fmt: skip
    op.create_index(
        "ix_honeynet_preflights_created",
        "honeynet_preflights",
        [sa.literal_column("created_at DESC")],
    )
    op.create_table(
        "honeynet_cells",
        *_base(),
        sa.Column("workspace_id", sa.UUID(), nullable=False),
        sa.Column("cell_key", sa.String(length=16), nullable=False),
        sa.Column("status", _STATUS, server_default="starting", nullable=False),
        sa.Column("session_id", sa.UUID(), nullable=True),
        sa.Column("actor_key", sa.String(length=128), nullable=False),
        sa.Column(
            "src_ips", postgresql.ARRAY(sa.String(length=64)), server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("trigger", sa.String(length=64), nullable=False),
        sa.Column("config_hash", sa.String(length=64), nullable=False),
        sa.Column("preflight_id", sa.UUID(), nullable=True),
        sa.Column("watermark", sa.String(length=64), nullable=False),
        sa.Column(
            "markers", postgresql.ARRAY(sa.String(length=128)), server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("network", sa.String(length=128), server_default="", nullable=False),
        sa.Column(
            "containers", postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"), nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("stopped_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("stop_reason", sa.String(length=32), nullable=True),
        sa.Column("error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["preflight_id"], ["honeynet_preflights.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cell_key"),
    )  # fmt: skip
    op.create_index(
        "ix_honeynet_cells_workspace_created",
        "honeynet_cells",
        ["workspace_id", sa.literal_column("created_at DESC")],
    )
    op.create_index(
        "uq_honeynet_cells_live_actor",
        "honeynet_cells",
        ["workspace_id", "actor_key"],
        unique=True,
        postgresql_where=sa.text("status IN ('starting', 'running')"),
    )
    op.create_index(
        "ix_honeynet_cells_markers", "honeynet_cells", ["markers"], postgresql_using="gin"
    )
    op.create_index("ix_honeynet_cells_status", "honeynet_cells", ["status"])


def _drop_values(type_name: str, values: tuple[str, ...], columns: tuple[tuple[str, str], ...]):
    """PostgreSQL cannot drop an enum value: rebuild the type with its other current labels
    (read from the catalog, so values added by other revisions survive)."""
    bind = op.get_bind()
    labels = [
        r[0]
        for r in bind.execute(
            sa.text(
                "SELECT enumlabel FROM pg_enum WHERE enumtypid = CAST(:t AS regtype)"
                " ORDER BY enumsortorder"
            ),
            {"t": type_name},
        )
        if r[0] not in values
    ]
    op.execute(f"ALTER TYPE {type_name} RENAME TO {type_name}_old")
    quoted = ", ".join(f"'{label}'" for label in labels)
    op.execute(f"CREATE TYPE {type_name} AS ENUM ({quoted})")
    for table, column in columns:
        op.execute(
            f"ALTER TABLE {table} ALTER COLUMN {column} TYPE {type_name}"
            f" USING {column}::text::{type_name}"
        )
    op.execute(f"DROP TYPE {type_name}_old")


def downgrade() -> None:
    op.drop_index("ix_honeynet_cells_status", table_name="honeynet_cells")
    op.drop_index("ix_honeynet_cells_markers", table_name="honeynet_cells")
    op.drop_index("uq_honeynet_cells_live_actor", table_name="honeynet_cells")
    op.drop_index("ix_honeynet_cells_workspace_created", table_name="honeynet_cells")
    op.drop_table("honeynet_cells")
    op.drop_index("ix_honeynet_preflights_created", table_name="honeynet_preflights")
    op.drop_table("honeynet_preflights")
    _STATUS.drop(op.get_bind(), checkfirst=True)
    op.execute(
        "DELETE FROM events WHERE protocol::text = 'host'"
        " OR action::text IN ('process.exec', 'file.read', 'net.flow')"
    )
    op.execute("DELETE FROM sensors WHERE kind::text = 'honeynet'")
    for type_name, values, columns in _ADDED:
        _drop_values(type_name, values, columns)
