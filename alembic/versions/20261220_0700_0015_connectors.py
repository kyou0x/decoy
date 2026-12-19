# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""connectors

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-20 07:00:00+00:00

Connector framework: configured connectors, their share/respond actions and cached
enrichments.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MODE = postgresql.ENUM("dry_run", "approve", "auto", name="action_mode", create_type=False)
_STATUS = postgresql.ENUM(
    "dry_run", "proposed", "approved", "rejected", "done", "failed",
    name="connector_action_status", create_type=False,
)  # fmt: skip
_SEVERITY = postgresql.ENUM(name="severity", create_type=False)
_DELIVERY = postgresql.ENUM(name="delivery_status", create_type=False)
_IOC_TYPE = postgresql.ENUM(name="ioc_type", create_type=False)


def _base() -> list[sa.Column]:
    return [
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
        sa.Column("workspace_id", sa.UUID(), nullable=False),
    ]


def upgrade() -> None:
    bind = op.get_bind()
    _MODE.create(bind, checkfirst=True)
    _STATUS.create(bind, checkfirst=True)
    op.create_table(
        "connectors",
        *_base(),
        sa.Column("kind", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("config", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("mode", _MODE, server_default="dry_run", nullable=False),
        sa.Column("min_severity", _SEVERITY, server_default="high", nullable=False),
        sa.Column("daily_quota", sa.Integer(), server_default=sa.text("500"), nullable=False),
        sa.Column("usage_day", sa.Date(), nullable=True),
        sa.Column("usage_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("action_cursor_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("action_cursor_id", sa.UUID(), nullable=True),
        sa.Column("last_status", _DELIVERY, nullable=True),
        sa.Column("last_status_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("workspace_id", "name", name="uq_connectors_workspace_name"),
    )
    op.create_table(
        "connector_actions",
        *_base(),
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column("capability", sa.String(length=16), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("target_type", _IOC_TYPE, nullable=False),
        sa.Column("target", sa.String(length=2048), nullable=False),
        sa.Column("alert_id", sa.UUID(), nullable=True),
        sa.Column("session_id", sa.UUID(), nullable=True),
        sa.Column("request", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", _STATUS, nullable=False),
        sa.Column("decided_by", sa.UUID(), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("external_id", sa.String(length=255), nullable=True),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connector_id"], ["connectors.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["session_id"], ["sessions.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["decided_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_connector_actions_workspace_created",
        "connector_actions",
        ["workspace_id", sa.text("created_at DESC")],
    )
    op.create_index(
        "ix_connector_actions_dedup",
        "connector_actions",
        ["connector_id", "action", "target", "created_at"],
    )
    op.create_index("ix_connector_actions_status", "connector_actions", ["connector_id", "status"])
    op.create_table(
        "ioc_enrichments",
        *_base(),
        sa.Column("connector_id", sa.UUID(), nullable=False),
        sa.Column("ioc_type", _IOC_TYPE, nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["workspace_id"], ["workspaces.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["connector_id"], ["connectors.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "connector_id", "ioc_type", "value", name="uq_ioc_enrichments_connector_value"
        ),
    )
    op.create_index(
        "ix_ioc_enrichments_workspace_value",
        "ioc_enrichments",
        ["workspace_id", "ioc_type", "value"],
    )


def downgrade() -> None:
    op.drop_table("ioc_enrichments")
    op.drop_table("connector_actions")
    op.drop_table("connectors")
    bind = op.get_bind()
    _STATUS.drop(bind, checkfirst=True)
    _MODE.drop(bind, checkfirst=True)
