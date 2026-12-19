# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Auth domain types."""

import uuid
from dataclasses import dataclass

from decoy.db.enums import ActorType, MemberRole

WRITE_ROLES: frozenset[MemberRole] = frozenset(
    {MemberRole.OWNER, MemberRole.ADMIN, MemberRole.ANALYST}
)
"""Roles allowed to modify workspace resources (decoys, alerts, lab runs, narratives)."""
ADMIN_ROLES: frozenset[MemberRole] = frozenset({MemberRole.OWNER, MemberRole.ADMIN})
"""Roles allowed to manage members, API keys, sensors, integrations and rules."""

API_KEY_MEMBER_ROLE = MemberRole.ANALYST
"""Effective role of a workspace API key."""


@dataclass(frozen=True, slots=True)
class Role:
    """Authenticated caller as seen by services.

    `workspace_id` is set for workspace-scoped requests (from the path for users,
    from the key for API keys, from the sensor row for sensors).
    """

    type: ActorType
    user_id: uuid.UUID | None = None
    api_key_id: uuid.UUID | None = None
    sensor_id: uuid.UUID | None = None
    organization_id: uuid.UUID | None = None
    workspace_id: uuid.UUID | None = None
    member_role: MemberRole | None = None
    is_superuser: bool = False

    @property
    def actor_id(self) -> uuid.UUID | None:
        return self.user_id or self.api_key_id or self.sensor_id

    @property
    def can_write(self) -> bool:
        return self.is_superuser or self.member_role in WRITE_ROLES

    @property
    def is_admin(self) -> bool:
        return self.is_superuser or self.member_role in ADMIN_ROLES

    def require_workspace_id(self) -> uuid.UUID:
        if self.workspace_id is None:
            raise ValueError("Role has no workspace scope")
        return self.workspace_id

    def require_organization_id(self) -> uuid.UUID:
        if self.organization_id is None:
            raise ValueError("Role has no organization scope")
        return self.organization_id


SYSTEM_ROLE = Role(type=ActorType.SYSTEM, is_superuser=True)
"""Role for the engine worker, seed scripts and other trusted internal callers."""
