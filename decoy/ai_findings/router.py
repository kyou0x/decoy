# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AI finding routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.ai_findings.schemas import AiFindingRead, AiFindingUpdate
from decoy.ai_findings.service import AiFindingService
from decoy.auth.dependencies import WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import AiFindingStatus, LureLayer
from decoy.pagination import CursorPage, Pagination
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/ai-findings", tags=["ai-findings"])


@router.get("")
async def ai_findings_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    status: Annotated[list[AiFindingStatus] | None, Query()] = None,
    internal_agent_id: Annotated[uuid.UUID | None, Query()] = None,
    layer: Annotated[LureLayer | None, Query()] = None,
) -> CursorPage[AiFindingRead]:
    """Lure obedience by the organization's own AI agents, newest first."""
    return await redact(
        db, role, await AiFindingService(db, role).list(page, status, internal_agent_id, layer)
    )


@router.get("/{finding_id}")
async def ai_findings_get(
    role: WorkspaceRole, db: AsyncDBSession, finding_id: uuid.UUID
) -> AiFindingRead:
    return await redact(db, role, await AiFindingService(db, role).get(finding_id))


@router.patch("/{finding_id}")
async def ai_findings_update(
    role: WorkspaceEditor, db: AsyncDBSession, finding_id: uuid.UUID, params: AiFindingUpdate
) -> AiFindingRead:
    """Change status (`open`, `acknowledged`, `resolved`); audited. A resolved finding reopens
    when the agent obeys the same lure again."""
    return await redact(db, role, await AiFindingService(db, role).update(finding_id, params))
