# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Audit log writes (create/update/delete only) and reads."""

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.audit.schemas import AuditLogRead
from decoy.auth.types import Role
from decoy.db.models import AuditLog
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


async def record(
    session: AsyncSession,
    role: Role,
    action: str,
    target_type: str,
    target_id: uuid.UUID | None,
    *,
    workspace_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    meta: dict[str, Any] | None = None,
) -> None:
    """Add an audit row to the session (caller commits)."""
    session.add(
        AuditLog(
            workspace_id=workspace_id if workspace_id is not None else role.workspace_id,
            organization_id=organization_id or role.organization_id,
            actor_type=role.type,
            actor_id=role.actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            meta=meta or {},
        )
    )


class AuditService(BaseWorkspaceService):
    service_name = "audit"

    async def list(
        self, params: CursorParams, target_type: str | None, target_id: uuid.UUID | None
    ) -> CursorPage[AuditLogRead]:
        stmt = select(AuditLog).where(AuditLog.workspace_id == self.workspace_id)
        if target_type:
            stmt = stmt.where(AuditLog.target_type == target_type)
        if target_id:
            stmt = stmt.where(AuditLog.target_id == target_id)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=AuditLog.created_at, id_col=AuditLog.id, params=params
        )
        return CursorPage(items=[AuditLogRead.model_validate(r) for r in rows], next_cursor=nxt)
