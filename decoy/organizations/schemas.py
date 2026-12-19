# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Organization API schemas."""

from pydantic import Field

from decoy.db.enums import MemberRole
from decoy.schemas import ResourceRead, Schema

SLUG_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"


class OrganizationCreate(Schema):
    name: str = Field(min_length=1, max_length=255)
    slug: str | None = Field(
        default=None, pattern=SLUG_PATTERN, description="Derived from name when null."
    )


class OrganizationRead(ResourceRead):
    name: str
    slug: str
    role: MemberRole
    """Caller's role in this organization."""
