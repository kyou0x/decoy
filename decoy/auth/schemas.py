# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Auth API schemas."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import EmailStr, Field

from decoy.db.enums import MemberRole
from decoy.schemas import ResourceRead, Schema


class RegisterRequest(Schema):
    email: EmailStr
    password: str = Field(min_length=8, max_length=256)
    name: str = Field(min_length=1, max_length=255)
    organization_name: str | None = Field(
        default=None,
        max_length=255,
        description="If set, also creates this organization (caller = owner) with a `Default` workspace.",
    )


class LoginRequest(Schema):
    email: EmailStr
    password: str


class UserRead(ResourceRead):
    email: str
    name: str
    is_superuser: bool
    last_login_at: datetime | None


class SsoProviderRead(Schema):
    kind: Literal["oidc", "saml"]
    name: str
    """Label of the sign-in button."""
    login_path: str
    """Browser navigates here to start sign-in."""


class SsoConfigRead(Schema):
    providers: list[SsoProviderRead]
    """Configured single sign-on providers; empty when SSO is off."""


class AuthTokenResponse(Schema):
    """Response of register and login. The same JWT is also set as the `decoy_session` cookie."""

    user: UserRead
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - OAuth token type, not a secret
    expires_at: datetime


class MembershipRead(Schema):
    organization_id: uuid.UUID
    organization_name: str
    organization_slug: str
    role: MemberRole


class WorkspaceSummary(Schema):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    slug: str


class MeRead(Schema):
    user: UserRead
    memberships: list[MembershipRead]
    workspaces: list[WorkspaceSummary]
    """Every workspace the user can access, across organizations."""
