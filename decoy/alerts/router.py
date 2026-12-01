"""Alert routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.alerts.schemas import AlertRead, AlertUpdate
from decoy.alerts.service import AlertService
from decoy.auth.dependencies import WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import AlertStatus, Severity
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/alerts", tags=["alerts"])


@router.get("")
async def alerts_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    severity: Annotated[list[Severity] | None, Query()] = None,
    session_id: Annotated[uuid.UUID | None, Query()] = None,
    decoy_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[AlertRead]:
    return await AlertService(db, role).list(page, status, severity, session_id, decoy_id)


@router.get("/{alert_id}")
async def alerts_get(role: WorkspaceRole, db: AsyncDBSession, alert_id: uuid.UUID) -> AlertRead:
    return await AlertService(db, role).get(alert_id)


@router.patch("/{alert_id}")
async def alerts_update(
    role: WorkspaceEditor, db: AsyncDBSession, alert_id: uuid.UUID, params: AlertUpdate
) -> AlertRead:
    """Change status; sets `acknowledged_by/at` or `resolved_at` accordingly."""
    return await AlertService(db, role).update(alert_id, params)
