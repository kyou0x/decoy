# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace and member API schemas."""

import uuid
from datetime import datetime

from pydantic import EmailStr, Field

from decoy.db.enums import MemberRole
from decoy.organizations.schemas import SLUG_PATTERN
from decoy.schemas import ResourceRead, Schema


class WorkspaceCreate(Schema):
    organization_id: uuid.UUID
    name: str = Field(min_length=1, max_length=255)
    slug: str | None = Field(
        default=None, pattern=SLUG_PATTERN, description="Derived from name when null."
    )


class WorkspaceRead(ResourceRead):
    organization_id: uuid.UUID
    name: str
    slug: str


class MemberCreate(Schema):
    """Adds an existing user (by email) to the workspace's organization."""

    email: EmailStr
    role: MemberRole = MemberRole.ANALYST


class MemberRead(Schema):
    user_id: uuid.UUID
    email: str
    name: str
    role: MemberRole
    joined_at: datetime
