# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet routes: preflight status, cells, attribution of exfiltrated data."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import HoneynetCellStatus
from decoy.honeynet.schemas import HoneynetAttribution, HoneynetCellRead, HoneynetStatus
from decoy.honeynet.service import HoneynetService
from decoy.honeynet.settings import HoneynetSettings
from decoy.pagination import CursorPage, Pagination
from decoy.privacy.service import read_view, redact

router = APIRouter(prefix="/workspaces/{workspace_id}/honeynet", tags=["honeynet"])


@router.get("/status")
async def honeynet_status(role: WorkspaceRole, db: AsyncDBSession) -> HoneynetStatus:
    """Whether cells may start (feature switch and the latest preflight), with its checks."""
    return await HoneynetService(db, role).status(HoneynetSettings.from_env())


@router.get("/cells")
async def honeynet_cells_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    st: Annotated[HoneynetCellStatus | None, Query(alias="status")] = None,
) -> CursorPage[HoneynetCellRead]:
    """Cells of the workspace, newest first."""
    return await redact(db, role, await HoneynetService(db, role).list_cells(page, st=st))


@router.get("/cells/{cell_id}")
async def honeynet_cells_get(
    role: WorkspaceRole, db: AsyncDBSession, cell_id: uuid.UUID
) -> HoneynetCellRead:
    return await redact(db, role, await HoneynetService(db, role).get_cell(cell_id))


@router.post("/cells/{cell_id}/stop")
async def honeynet_cells_stop(
    role: WorkspaceAdmin, db: AsyncDBSession, cell_id: uuid.UUID
) -> HoneynetCellRead:
    """Stop routing into the cell now; the controller removes it at its next sweep."""
    return await redact(db, role, await HoneynetService(db, role).request_stop(cell_id))


@router.get("/attribution")
async def honeynet_attribution(
    role: WorkspaceRole,
    db: AsyncDBSession,
    value: Annotated[str, Query(min_length=4, max_length=128)],
) -> list[HoneynetAttribution]:
    """Which cell (and so which session) a leaked value came from: watermark, canary id,
    customer reference, honeytoken access key id or synthetic username."""
    rows = await HoneynetService(db, role).attribution(value)
    view = await read_view(db, role)
    return (
        rows
        if view is None
        else [
            HoneynetAttribution.model_validate(view.scrub(r.model_dump(mode="json"))) for r in rows
        ]
    )
