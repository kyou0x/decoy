# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Overview route."""

from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.overview.schemas import OverviewRead, OverviewWindow
from decoy.overview.service import OverviewService
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/overview", tags=["overview"])


@router.get("")
async def overview_get(
    role: WorkspaceRole,
    db: AsyncDBSession,
    window: Annotated[OverviewWindow, Query()] = OverviewWindow.D7,
) -> OverviewRead:
    return await redact(db, role, await OverviewService(db, role).get(window))
