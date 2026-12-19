# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics plane routes: health, patient-zero retro-hunts, telemetry detector findings."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.analytics.schemas import (
    AnalyticsHealth,
    FindingRead,
    HuntCreate,
    HuntDetail,
    HuntRead,
    PatientZero,
)
from decoy.analytics.service import AnalyticsService
from decoy.auth.dependencies import WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import DetectorKind, HuntStatus
from decoy.pagination import CursorPage, Pagination
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/analytics", tags=["analytics"])


@router.get("/health")
async def analytics_health(role: WorkspaceRole, db: AsyncDBSession) -> AnalyticsHealth:
    """ClickHouse reachability, telemetry table sizes and detector configuration."""
    return await AnalyticsService(db, role).health()


@router.get("/hunts")
async def hunts_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    status: Annotated[HuntStatus | None, Query()] = None,
    session_id: Annotated[uuid.UUID | None, Query()] = None,
    operation_id: Annotated[uuid.UUID | None, Query()] = None,
) -> CursorPage[HuntRead]:
    """Retro-hunts, newest first."""
    return await redact(
        db,
        role,
        await AnalyticsService(db, role).list_hunts(
            page, st=status, session_id=session_id, operation_id=operation_id
        ),
    )


@router.post("/hunts", status_code=status.HTTP_202_ACCEPTED)
async def hunts_create(role: WorkspaceEditor, db: AsyncDBSession, params: HuntCreate) -> HuntRead:
    """Queue the retro-hunt of a session now (re-runs a finished one). 409 when analytics is
    disabled or the hunt is running."""
    return await redact(db, role, await AnalyticsService(db, role).create_hunt(params))


@router.get("/hunts/{hunt_id}")
async def hunts_get(role: WorkspaceRole, db: AsyncDBSession, hunt_id: uuid.UUID) -> HuntDetail:
    return await redact(db, role, await AnalyticsService(db, role).get_hunt(hunt_id))


@router.get("/patient-zero")
async def patient_zero_get(
    role: WorkspaceRole,
    db: AsyncDBSession,
    session_id: Annotated[uuid.UUID | None, Query()] = None,
    operation_id: Annotated[uuid.UUID | None, Query()] = None,
) -> PatientZero:
    """Earliest internal hosts matching the hunts of a session, or of every session of an
    operation. Pass exactly one of `session_id`, `operation_id`."""
    return await redact(
        db,
        role,
        await AnalyticsService(db, role).patient_zero(
            session_id=session_id, operation_id=operation_id
        ),
    )


@router.get("/findings")
async def findings_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    host: Annotated[str | None, Query(max_length=255)] = None,
    detector: Annotated[DetectorKind | None, Query()] = None,
) -> CursorPage[FindingRead]:
    """Telemetry detector findings, newest first (each also raised an `analytics` alert)."""
    return await redact(
        db, role, await AnalyticsService(db, role).list_findings(page, host=host, detector=detector)
    )
