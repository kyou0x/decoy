# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace attack graph orchestration."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from decoy.db.models import Decoy, Event, Session
from decoy.engine.context import DecoyInfo
from decoy.engine.types import GraphPayload
from decoy.service import BaseWorkspaceService

MAX_SESSIONS = 200
MAX_EVENTS = 5000


class GraphService(BaseWorkspaceService):
    service_name = "graph"

    async def workspace_graph(self, since: datetime | None) -> GraphPayload:
        from decoy.engine.graph import build_workspace_graph

        since = since or datetime.now(UTC) - timedelta(days=7)
        sessions = list(
            (
                await self.session.scalars(
                    select(Session)
                    .where(Session.workspace_id == self.workspace_id, Session.last_seen_at >= since)
                    .order_by(Session.last_seen_at.desc())
                    .limit(MAX_SESSIONS)
                )
            ).all()
        )
        ids = [s.id for s in sessions]
        events = (
            list(
                (
                    await self.session.scalars(
                        select(Event)
                        .where(Event.workspace_id == self.workspace_id, Event.session_id.in_(ids))
                        .order_by(Event.occurred_at.desc())
                        .limit(MAX_EVENTS)
                    )
                ).all()
            )
            if ids
            else []
        )
        events.reverse()
        decoys = (
            await self.session.scalars(select(Decoy).where(Decoy.workspace_id == self.workspace_id))
        ).all()
        from decoy.engine.deception_store import handoff_chain, handoff_issuers

        issuers = await handoff_issuers(
            self.session, self.workspace_id, (s.credential_lineage for s in sessions)
        )
        chain = await handoff_chain(
            self.session, self.workspace_id, ids, (s.credential_lineage for s in sessions)
        )
        return build_workspace_graph(
            sessions,
            events,
            decoys=[DecoyInfo.from_model(d) for d in decoys],
            handoff_issuers=issuers,
            handoff_chain=chain,
        )
