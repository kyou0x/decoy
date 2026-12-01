"""Lab routes: global scenario catalog and workspace runs."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.auth.dependencies import CurrentUser, WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import LabRunStatus
from decoy.lab.schemas import LabRunCreate, LabRunRead, LabRunUpdate, LabScenarioRead
from decoy.lab.service import LabRunService, LabScenarioService
from decoy.pagination import CursorPage, Pagination

scenarios_router = APIRouter(prefix="/lab/scenarios", tags=["lab"])
router = APIRouter(prefix="/workspaces/{workspace_id}/lab/runs", tags=["lab"])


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
) -> CursorPage[LabRunRead]:
    return await LabRunService(db, role).list(page, scenario_id, status)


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
