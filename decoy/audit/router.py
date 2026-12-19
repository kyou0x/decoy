# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Audit log route."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.audit.schemas import AuditLogRead
from decoy.audit.service import AuditService
from decoy.auth.dependencies import WorkspaceAdmin
from decoy.db.engine import AsyncDBSession
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/audit-logs", tags=["audit"])


@router.get("")
async def audit_logs_list(
    role: WorkspaceAdmin,
    db: AsyncDBSession,
    page: Pagination,
    target_type: Annotated[str | None, Query()] = None,
    target_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[AuditLogRead]:
    return await AuditService(db, role).list(page, target_type, target_id)
