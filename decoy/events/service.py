# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Event read service."""

import uuid
from datetime import datetime

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy.db.enums import EventAction, Protocol
from decoy.db.models import Event
from decoy.events.schemas import EventRead
from decoy.pagination import CursorPage, CursorParams, SortOrder
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


class EventService(BaseWorkspaceService):
    service_name = "events"

    async def list(
        self,
        params: CursorParams,
        *,
        session_id: uuid.UUID | None,
        decoy_id: uuid.UUID | None,
        sensor_id: uuid.UUID | None,
        protocol: Protocol | None,
        action: EventAction | None,
        since: datetime | None,
        until: datetime | None,
        order: SortOrder,
    ) -> CursorPage[EventRead]:
        stmt = select(Event).where(Event.workspace_id == self.workspace_id)
        if session_id:
            stmt = stmt.where(Event.session_id == session_id)
        if decoy_id:
            stmt = stmt.where(Event.decoy_id == decoy_id)
        if sensor_id:
            stmt = stmt.where(Event.sensor_id == sensor_id)
        if protocol:
            stmt = stmt.where(Event.protocol == protocol)
        if action:
            stmt = stmt.where(Event.action == action)
        if since:
            stmt = stmt.where(Event.occurred_at >= since)
        if until:
            stmt = stmt.where(Event.occurred_at < until)
        rows, nxt = await paginate(
            self.session,
            stmt,
            ts_col=Event.occurred_at,
            id_col=Event.id,
            params=params,
            order=order,
        )
        return CursorPage(items=[EventRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def get(self, event_id: uuid.UUID) -> EventRead:
        row = await self.session.scalar(
            select(Event).where(Event.id == event_id, Event.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Event not found")
        return EventRead.model_validate(row)
