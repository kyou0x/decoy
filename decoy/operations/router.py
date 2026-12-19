# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation routes."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.operations.schemas import OperationDetail, OperationRead
from decoy.operations.service import OperationService
from decoy.pagination import CursorPage, Pagination
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/operations", tags=["operations"])


@router.get("")
async def operations_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    since: Annotated[datetime | None, Query(description="last_seen_at >= since")] = None,
) -> CursorPage[OperationRead]:
    """Operations ordered by `last_seen_at` desc; member sessions via
    `GET .../sessions?operation_id=`."""
    return await redact(
        db, role, await OperationService(db, role).list_operations(page, since=since)
    )


@router.get("/{operation_id}")
async def operations_get(
    role: WorkspaceRole, db: AsyncDBSession, operation_id: uuid.UUID
) -> OperationDetail:
    return await redact(db, role, await OperationService(db, role).get(operation_id))
