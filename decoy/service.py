# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Base classes for services (business logic layer)."""

import uuid
from typing import ClassVar

from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import SYSTEM_ROLE, Role


class BaseService:
    """Service with a DB session and the caller's role."""

    service_name: ClassVar[str] = "base"

    def __init__(self, session: AsyncSession, role: Role | None = None) -> None:
        self.session = session
        self.role = role or SYSTEM_ROLE


class BaseWorkspaceService(BaseService):
    """Service bound to one workspace. Every query must filter on `self.workspace_id`."""

    def __init__(self, session: AsyncSession, role: Role) -> None:
        super().__init__(session, role)
        self.workspace_id: uuid.UUID = role.require_workspace_id()
