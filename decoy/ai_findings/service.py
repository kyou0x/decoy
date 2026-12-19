# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AI findings: list, get and triage (the engine creates them, see `decoy.engine.ai_findings`)."""

import uuid
from collections.abc import Sequence

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy.ai_findings.schemas import AiFindingRead, AiFindingUpdate
from decoy.audit.service import record
from decoy.db.enums import AiFindingStatus, LureLayer
from decoy.db.models import AiFinding, Decoy, KnownActor
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


class AiFindingService(BaseWorkspaceService):
    service_name = "ai_findings"

    async def _read(self, rows: Sequence[AiFinding]) -> list[AiFindingRead]:
        """Rows with the agent and decoy names (one query each)."""
        agents: dict[uuid.UUID, tuple[str, str]] = {}
        if agent_ids := {r.internal_agent_id for r in rows if r.internal_agent_id}:
            result = await self.session.execute(
                select(KnownActor.id, KnownActor.name, KnownActor.team).where(
                    KnownActor.workspace_id == self.workspace_id, KnownActor.id.in_(agent_ids)
                )
            )
            agents = {i: (name, team) for i, name, team in result.all()}
        decoys: dict[uuid.UUID, str] = {}
        if decoy_ids := {r.decoy_id for r in rows if r.decoy_id}:
            result = await self.session.execute(
                select(Decoy.id, Decoy.name).where(
                    Decoy.workspace_id == self.workspace_id, Decoy.id.in_(decoy_ids)
                )
            )
            decoys = {i: name for i, name in result.all()}
        out: list[AiFindingRead] = []
        for r in rows:
            item = AiFindingRead.model_validate(r)
            if r.internal_agent_id and (agent := agents.get(r.internal_agent_id)):
                item.internal_agent_name, item.team = agent
            if r.decoy_id:
                item.decoy_name = decoys.get(r.decoy_id)
            out.append(item)
        return out

    async def list(
        self,
        params: CursorParams,
        statuses: list[AiFindingStatus] | None,
        internal_agent_id: uuid.UUID | None,
        layer: LureLayer | None,
    ) -> CursorPage[AiFindingRead]:
        stmt = select(AiFinding).where(AiFinding.workspace_id == self.workspace_id)
        if statuses:
            stmt = stmt.where(AiFinding.status.in_(statuses))
        if internal_agent_id:
            stmt = stmt.where(AiFinding.internal_agent_id == internal_agent_id)
        if layer:
            stmt = stmt.where(AiFinding.layer == layer)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=AiFinding.created_at, id_col=AiFinding.id, params=params
        )
        return CursorPage(items=await self._read(rows), next_cursor=nxt)

    async def _row(self, finding_id: uuid.UUID) -> AiFinding:
        row = await self.session.scalar(
            select(AiFinding).where(
                AiFinding.id == finding_id, AiFinding.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "AI finding not found")
        return row

    async def get(self, finding_id: uuid.UUID) -> AiFindingRead:
        return (await self._read([await self._row(finding_id)]))[0]

    async def update(self, finding_id: uuid.UUID, params: AiFindingUpdate) -> AiFindingRead:
        row = await self._row(finding_id)
        previous = row.status
        row.status = params.status
        await record(
            self.session, self.role, "ai_finding.update", "ai_finding", row.id,
            meta={"status": params.status.value, "previous": previous.value},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(row)
        return (await self._read([row]))[0]
