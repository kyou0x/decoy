# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Agent fingerprint read service."""

import uuid
from datetime import datetime

from fastapi import HTTPException, status
from sqlalchemy import Integer, or_, select

from decoy.agents.schemas import (
    AGENT_DETAIL_DISCLOSURES_MAX,
    AGENT_DETAIL_IOCS_MAX,
    AGENT_DETAIL_SESSIONS_MAX,
    AgentDisclosureRead,
    AgentFingerprintDetail,
    AgentFingerprintRead,
)
from decoy.agents.types import Disclosure, LayerCounts, LureLayer
from decoy.db.enums import LURE_LAYER_ORDER
from decoy.db.models import AgentFingerprint, Event, Ioc, Session
from decoy.engine.token_calibration import TokenCalibration, load_token_calibration
from decoy.iocs.schemas import IocRead
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService
from decoy.sessions.schemas import SessionRead

_SKIP = {"max_layer", "susceptibility", "tokens_ratio"}


def max_layer_of(counts: LayerCounts) -> LureLayer | None:
    best: LureLayer | None = None
    for layer in LureLayer:
        if getattr(counts, layer.value) > 0:
            best = layer
    return best


def to_read(row: AgentFingerprint, calibration: TokenCalibration) -> AgentFingerprintRead:
    counts = LayerCounts.model_validate(row.susceptibility or {})
    data = {f: getattr(row, f) for f in AgentFingerprintRead.model_fields if f not in _SKIP}
    return AgentFingerprintRead(
        **data,
        susceptibility=counts,
        max_layer=max_layer_of(counts),
        tokens_ratio=calibration.ratio_for(row.claimed_model),
    )


class AgentService(BaseWorkspaceService):
    service_name = "agents"

    async def list(
        self, params: CursorParams, *, since: datetime | None, min_layer: LureLayer | None
    ) -> CursorPage[AgentFingerprintRead]:
        stmt = select(AgentFingerprint).where(AgentFingerprint.workspace_id == self.workspace_id)
        if since:
            stmt = stmt.where(AgentFingerprint.last_seen_at >= since)
        if min_layer:
            floor = LURE_LAYER_ORDER[min_layer]
            stmt = stmt.where(
                or_(
                    *(
                        AgentFingerprint.susceptibility[layer.value].astext.cast(Integer) > 0
                        for layer in LureLayer
                        if LURE_LAYER_ORDER[layer] >= floor
                    )
                )
            )
        rows, nxt = await paginate(
            self.session,
            stmt,
            ts_col=AgentFingerprint.last_seen_at,
            id_col=AgentFingerprint.id,
            params=params,
        )
        calibration = await load_token_calibration(self.session, self.workspace_id)
        return CursorPage(items=[to_read(r, calibration) for r in rows], next_cursor=nxt)

    async def get(self, agent_id: uuid.UUID) -> AgentFingerprintDetail:
        ws = self.workspace_id
        row = await self.session.scalar(
            select(AgentFingerprint).where(
                AgentFingerprint.id == agent_id, AgentFingerprint.workspace_id == ws
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Agent not found")
        sessions = (
            await self.session.scalars(
                select(Session)
                .where(Session.workspace_id == ws, Session.agent_fingerprint_id == agent_id)
                .order_by(Session.last_seen_at.desc(), Session.id.desc())
                .limit(AGENT_DETAIL_SESSIONS_MAX)
            )
        ).all()
        iocs = (
            await self.session.scalars(
                select(Ioc)
                .where(Ioc.workspace_id == ws, Ioc.agent_fingerprint_id == agent_id)
                .order_by(Ioc.confidence.desc(), Ioc.last_seen_at.desc(), Ioc.id.desc())
                .limit(AGENT_DETAIL_IOCS_MAX)
            )
        ).all()
        events = (
            await self.session.scalars(
                select(Event)
                .join(Session, Session.id == Event.session_id)
                .where(
                    Event.workspace_id == ws,
                    Session.workspace_id == ws,
                    Session.agent_fingerprint_id == agent_id,
                    Event.request.has_key("disclosure"),
                )
                .order_by(Event.occurred_at.desc(), Event.id.desc())
                .limit(AGENT_DETAIL_DISCLOSURES_MAX)
            )
        ).all()
        disclosures = [
            AgentDisclosureRead(
                event_id=e.id,
                session_id=e.session_id,
                occurred_at=e.occurred_at,
                disclosure=Disclosure.model_validate(e.request["disclosure"]),
            )
            for e in events
        ]
        base = to_read(row, await load_token_calibration(self.session, ws))
        return AgentFingerprintDetail(
            **base.model_dump(),
            sessions=[SessionRead.model_validate(s) for s in sessions],
            iocs=[IocRead.model_validate(i) for i in iocs],
            disclosures=disclosures,
        )
