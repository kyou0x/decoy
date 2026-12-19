# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Session routes."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import Classification, IntentStage, ScoreName, SessionStatus
from decoy.engine.types import GraphPayload, SessionNarrative
from decoy.pagination import CursorPage, Pagination
from decoy.privacy.service import redact
from decoy.sessions.schemas import NarrativeRegenerate, SessionDetail, SessionRead
from decoy.sessions.service import SessionService

router = APIRouter(prefix="/workspaces/{workspace_id}/sessions", tags=["sessions"])


@router.get("")
async def sessions_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    classification: Annotated[Classification | None, Query()] = None,
    status: Annotated[SessionStatus | None, Query()] = None,
    intent: Annotated[IntentStage | None, Query(description="recon, access or abuse")] = None,
    min_score: Annotated[int | None, Query(ge=0, le=100)] = None,
    score: Annotated[
        ScoreName, Query(description="Score that `min_score` applies to.")
    ] = ScoreName.MALICIOUS,
    decoy_id: Annotated[uuid.UUID | None, Query()] = None,
    operation_id: Annotated[uuid.UUID | None, Query()] = None,
    since: Annotated[datetime | None, Query(description="last_seen_at >= since")] = None,
) -> CursorPage[SessionRead]:
    """Sessions ordered by `last_seen_at` desc; the cursor encodes `(last_seen_at, id)`."""
    out = await SessionService(db, role).list(
        page,
        classification=classification,
        st=status,
        intent=intent,
        min_score=min_score,
        score=score,
        decoy_id=decoy_id,
        operation_id=operation_id,
        since=since,
    )
    return await redact(db, role, out)


@router.get("/{session_id}")
async def sessions_get(
    role: WorkspaceRole, db: AsyncDBSession, session_id: uuid.UUID
) -> SessionDetail:
    return await redact(db, role, await SessionService(db, role).get(session_id))


@router.get("/{session_id}/graph")
async def sessions_get_graph(
    role: WorkspaceRole, db: AsyncDBSession, session_id: uuid.UUID
) -> GraphPayload:
    return await redact(db, role, await SessionService(db, role).graph(session_id))


@router.post("/{session_id}/narrative")
async def sessions_regenerate_narrative(
    role: WorkspaceEditor, db: AsyncDBSession, session_id: uuid.UUID, params: NarrativeRegenerate
) -> SessionNarrative:
    """Regenerate the LLM narrative synchronously. 409 when the LLM is disabled."""
    return await redact(db, role, await SessionService(db, role).regenerate_narrative(session_id))
