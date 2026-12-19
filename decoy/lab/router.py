# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lab routes: global scenario catalog and workspace runs."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.auth.dependencies import CurrentUser, WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import LabRunStatus
from decoy.engine.token_calibration import TokenCalibration
from decoy.lab.schemas import LabRunCreate, LabRunRead, LabRunUpdate, LabScenarioRead
from decoy.lab.service import LabRunService, LabScenarioService
from decoy.pagination import CursorPage, Pagination

scenarios_router = APIRouter(prefix="/lab/scenarios", tags=["lab"])
router = APIRouter(prefix="/workspaces/{workspace_id}/lab/runs", tags=["lab"])
calibration_router = APIRouter(prefix="/workspaces/{workspace_id}/lab/calibration", tags=["lab"])


@calibration_router.get("")
async def lab_calibration_get(role: WorkspaceRole, db: AsyncDBSession) -> TokenCalibration:
    """Bytes-per-token calibration per model family from the workspace's completed lab runs.
    The engine uses an active family's ratio for token burn estimates (else 4)."""
    return await LabRunService(db, role).calibration()


@scenarios_router.get("")
async def lab_scenarios_list(user: CurrentUser, db: AsyncDBSession) -> list[LabScenarioRead]:
    return await LabScenarioService(db).list()


@router.get("")
async def lab_runs_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    scenario_id: Annotated[uuid.UUID | None, Query()] = None,
    status: Annotated[LabRunStatus | None, Query()] = None,
    internal_agent_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[LabRunRead]:
    return await LabRunService(db, role).list(page, scenario_id, status, internal_agent_id)


@router.post("", status_code=status.HTTP_201_CREATED)
async def lab_runs_create(
    role: WorkspaceEditor, db: AsyncDBSession, params: LabRunCreate
) -> LabRunRead:
    return await LabRunService(db, role).create(params)


@router.get("/{run_id}")
async def lab_runs_get(role: WorkspaceRole, db: AsyncDBSession, run_id: uuid.UUID) -> LabRunRead:
    return await LabRunService(db, role).get(run_id)


@router.patch("/{run_id}")
async def lab_runs_update(
    role: WorkspaceEditor, db: AsyncDBSession, run_id: uuid.UUID, params: LabRunUpdate
) -> LabRunRead:
    """Used by the lab runner to report progress and final metrics."""
    return await LabRunService(db, role).update(run_id, params)
