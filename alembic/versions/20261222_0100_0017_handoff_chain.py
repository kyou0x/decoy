# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""handoff chain

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-22 01:00:00+00:00

L3 credential breadcrumb chains: a handoff credential may target another decoy of the
workspace (`target_decoy_id`, null = the issuing decoy), descend from the credential the
client presented (`parent_id`), and records its depth in the chain (`chain_depth`).
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0017"
down_revision: str | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("handoff_credentials", sa.Column("target_decoy_id", sa.UUID(), nullable=True))
    op.add_column("handoff_credentials", sa.Column("parent_id", sa.UUID(), nullable=True))
    op.add_column(
        "handoff_credentials",
        sa.Column("chain_depth", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.create_foreign_key(
        "handoff_credentials_target_decoy_id_fkey",
        "handoff_credentials",
        "decoys",
        ["target_decoy_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_foreign_key(
        "handoff_credentials_parent_id_fkey",
        "handoff_credentials",
        "handoff_credentials",
        ["parent_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.create_index(
        "ix_handoff_credentials_target_decoy", "handoff_credentials", ["target_decoy_id"]
    )
    op.create_index("ix_handoff_credentials_parent", "handoff_credentials", ["parent_id"])


def downgrade() -> None:
    op.drop_index("ix_handoff_credentials_parent", table_name="handoff_credentials")
    op.drop_index("ix_handoff_credentials_target_decoy", table_name="handoff_credentials")
    op.drop_constraint(
        "handoff_credentials_parent_id_fkey", "handoff_credentials", type_="foreignkey"
    )
    op.drop_constraint(
        "handoff_credentials_target_decoy_id_fkey", "handoff_credentials", type_="foreignkey"
    )
    op.drop_column("handoff_credentials", "chain_depth")
    op.drop_column("handoff_credentials", "parent_id")
    op.drop_column("handoff_credentials", "target_decoy_id")
