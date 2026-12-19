# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""ioc lifecycle

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-20 04:00:00+00:00

IOCs get `valid_until` (last sighting + validity per type) and analyst revocation, and an
index on `updated_at` for incremental TAXII polls.
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen copy of decoy.db.enums.IOC_VALID_DAYS at this revision.
_VALID_DAYS = {
    "ipv4": 30,
    "ipv6": 30,
    "url": 30,
    "user_agent": 90,
    "ja4": 180,
    "ja4h": 180,
    "lure_token": 365,
    "honeytoken": 365,
    "model_claim": 180,
    "operator_claim": 180,
    "objective": 180,
    "tool_name": 180,
    "prompt_fragment": 180,
}


def upgrade() -> None:
    op.add_column("iocs", sa.Column("valid_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("iocs", sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("iocs", sa.Column("revoked_by", sa.UUID(), nullable=True))
    op.add_column("iocs", sa.Column("revoked_reason", sa.Text(), nullable=True))
    op.add_column(
        "iocs",
        sa.Column("stix_generation", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.create_foreign_key(
        "iocs_revoked_by_fkey", "iocs", "users", ["revoked_by"], ["id"], ondelete="SET NULL"
    )
    cases = " ".join(f"WHEN '{t}' THEN {d}" for t, d in _VALID_DAYS.items())
    op.execute(
        "UPDATE iocs SET valid_until = last_seen_at"  # noqa: S608 (constants above, no input)
        f" + make_interval(days => CASE CAST(type AS text) {cases} ELSE 90 END)"
    )
    op.alter_column("iocs", "valid_until", nullable=False)
    op.create_index("ix_iocs_workspace_updated", "iocs", ["workspace_id", "updated_at"])


def downgrade() -> None:
    op.drop_index("ix_iocs_workspace_updated", table_name="iocs")
    op.drop_constraint("iocs_revoked_by_fkey", "iocs", type_="foreignkey")
    op.drop_column("iocs", "stix_generation")
    op.drop_column("iocs", "revoked_reason")
    op.drop_column("iocs", "revoked_by")
    op.drop_column("iocs", "revoked_at")
    op.drop_column("iocs", "valid_until")
