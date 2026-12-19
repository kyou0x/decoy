# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation read service."""

import uuid
from datetime import datetime

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy.db.models import Operation
from decoy.operations.schemas import OperationDetail, OperationRead
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


class OperationService(BaseWorkspaceService):
    service_name = "operations"

    async def list_operations(
        self, params: CursorParams, *, since: datetime | None = None
    ) -> CursorPage[OperationRead]:
        stmt = select(Operation).where(Operation.workspace_id == self.workspace_id)
        if since:
            stmt = stmt.where(Operation.last_seen_at >= since)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Operation.last_seen_at, id_col=Operation.id, params=params
        )
        return CursorPage(items=[OperationRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def get(self, operation_id: uuid.UUID) -> OperationDetail:
        row = await self.session.scalar(
            select(Operation).where(
                Operation.id == operation_id, Operation.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Operation not found")
        return OperationDetail.model_validate(row)
