# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Event routes."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import EventAction, Protocol
from decoy.events.schemas import EventRead
from decoy.events.service import EventService
from decoy.pagination import CursorPage, Pagination, SortOrder
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/events", tags=["events"])


@router.get("")
async def events_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    session_id: Annotated[uuid.UUID | None, Query()] = None,
    decoy_id: Annotated[uuid.UUID | None, Query()] = None,
    sensor_id: Annotated[uuid.UUID | None, Query()] = None,
    protocol: Annotated[Protocol | None, Query()] = None,
    action: Annotated[EventAction | None, Query()] = None,
    since: Annotated[datetime | None, Query(description="occurred_at >= since")] = None,
    until: Annotated[datetime | None, Query(description="occurred_at < until")] = None,
    order: Annotated[SortOrder, Query(description="By occurred_at.")] = SortOrder.DESC,
) -> CursorPage[EventRead]:
    """Events ordered by `occurred_at`; the cursor encodes `(occurred_at, id)`.
    Internal identifiers are pseudonymized for non-admins when the workspace says so."""
    page_out = await EventService(db, role).list(
        page,
        session_id=session_id,
        decoy_id=decoy_id,
        sensor_id=sensor_id,
        protocol=protocol,
        action=action,
        since=since,
        until=until,
        order=order,
    )
    return await redact(db, role, page_out)


@router.get("/{event_id}")
async def events_get(role: WorkspaceRole, db: AsyncDBSession, event_id: uuid.UUID) -> EventRead:
    return await redact(db, role, await EventService(db, role).get(event_id))
