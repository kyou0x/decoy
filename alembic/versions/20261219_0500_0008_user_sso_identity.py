# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""user sso identity

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-19 05:00:00+00:00

The IdP identity columns now serve OIDC and SAML: `oidc_issuer`/`oidc_subject` become
`sso_issuer`/`sso_subject`.
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column("users", "oidc_issuer", new_column_name="sso_issuer")
    op.alter_column("users", "oidc_subject", new_column_name="sso_subject")
    op.execute(
        "ALTER TABLE users RENAME CONSTRAINT uq_users_oidc_identity TO uq_users_sso_identity"
    )


def downgrade() -> None:
    op.execute(
        "ALTER TABLE users RENAME CONSTRAINT uq_users_sso_identity TO uq_users_oidc_identity"
    )
    op.alter_column("users", "sso_subject", new_column_name="oidc_subject")
    op.alter_column("users", "sso_issuer", new_column_name="oidc_issuer")
