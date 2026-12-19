# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Session read service + graph/narrative orchestration (engine does the heavy lifting)."""

import builtins
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import Integer, select

from decoy.db.enums import Classification, IntentStage, ScoreName, SessionStatus
from decoy.db.models import Decoy, Event, Session
from decoy.engine.context import DecoyInfo
from decoy.engine.types import GraphPayload, SessionNarrative
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService
from decoy.sessions.schemas import SessionDetail, SessionRead

MAX_EVENTS = 500


class SessionService(BaseWorkspaceService):
    service_name = "sessions"

    async def list(
        self,
        params: CursorParams,
        *,
        classification: Classification | None,
        st: SessionStatus | None,
        intent: IntentStage | None = None,
        min_score: int | None,
        score: ScoreName,
        decoy_id: uuid.UUID | None,
        operation_id: uuid.UUID | None = None,
        since: datetime | None,
    ) -> CursorPage[SessionRead]:
        stmt = select(Session).where(Session.workspace_id == self.workspace_id)
        if classification:
            stmt = stmt.where(Session.classification == classification)
        if st:
            stmt = stmt.where(Session.status == st)
        if intent:
            stmt = stmt.where(Session.intent == intent)
        if min_score is not None:
            stmt = stmt.where(Session.scores[score.value].astext.cast(Integer) >= min_score)
        if decoy_id:
            stmt = stmt.where(Session.decoy_ids.any_() == decoy_id)
        if operation_id:
            stmt = stmt.where(Session.operation_id == operation_id)
        if since:
            stmt = stmt.where(Session.last_seen_at >= since)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Session.last_seen_at, id_col=Session.id, params=params
        )
        return CursorPage(items=[SessionRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def _row(self, session_id: uuid.UUID) -> Session:
        row = await self.session.scalar(
            select(Session).where(
                Session.id == session_id, Session.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found")
        return row

    async def _events(self, session_id: uuid.UUID) -> builtins.list[Event]:
        """Last `MAX_EVENTS` events of the session, chronological."""
        rows = (
            await self.session.scalars(
                select(Event)
                .where(Event.session_id == session_id, Event.workspace_id == self.workspace_id)
                .order_by(Event.occurred_at.desc(), Event.id.desc())
                .limit(MAX_EVENTS)
            )
        ).all()
        return list(reversed(rows))

    async def get(self, session_id: uuid.UUID) -> SessionDetail:
        return SessionDetail.model_validate(await self._row(session_id))

    async def graph(self, session_id: uuid.UUID) -> GraphPayload:
        from decoy.engine.graph import build_session_graph

        row = await self._row(session_id)
        decoys = await self._decoy_infos()
        from decoy.engine.deception_store import handoff_chain, handoff_issuers

        issuers = await handoff_issuers(self.session, self.workspace_id, [row.credential_lineage])
        chain = await handoff_chain(
            self.session, self.workspace_id, [row.id], [row.credential_lineage]
        )
        return build_session_graph(
            row,
            await self._events(session_id),
            decoys=decoys,
            handoff_issuers=issuers,
            handoff_chain=chain,
        )

    async def _decoy_infos(self) -> builtins.list[DecoyInfo]:
        rows = (
            await self.session.scalars(select(Decoy).where(Decoy.workspace_id == self.workspace_id))
        ).all()
        return [DecoyInfo.from_model(d) for d in rows]

    async def regenerate_narrative(self, session_id: uuid.UUID) -> SessionNarrative:
        # TODO(backend): `NarrativeRegenerate.model` override is not forwarded; the engine
        # function takes no model argument.
        from decoy.engine.narrative import LLMDisabledError, NarrativeError, generate_narrative

        row = await self._row(session_id)
        try:
            narrative = await generate_narrative(row, await self._events(session_id))
        except LLMDisabledError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, "LLM narrative is disabled") from exc
        except NarrativeError as exc:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, f"Narrative failed: {exc}") from exc
        details: dict[str, Any] = narrative.model_dump(mode="json")
        row.narrative = narrative.narrative
        row.narrative_model = narrative.model
        row.narrative_details = details
        row.narrative_generated_at = narrative.generated_at or datetime.now(UTC)
        await self.session.commit()
        return narrative
