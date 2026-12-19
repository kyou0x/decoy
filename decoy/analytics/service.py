# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics read service and manual hunts."""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import String, cast, func, select
from sqlalchemy.dialects.postgresql import aggregate_order_by

from decoy import config
from decoy.analytics.clickhouse import TelemetryError, get_telemetry_client
from decoy.analytics.detectors import configured_model
from decoy.analytics.hunts import queue_session_hunt
from decoy.analytics.schemas import (
    AnalyticsHealth,
    FindingRead,
    HuntCreate,
    HuntDetail,
    HuntHitRead,
    HuntRead,
    PatientZero,
    PatientZeroCandidate,
    TelemetryTableStats,
)
from decoy.analytics.window_rules import active_rules
from decoy.audit.service import record
from decoy.db.enums import DetectorKind, HuntStatus, HuntTrigger, IndicatorKind
from decoy.db.models import AnalyticsFinding, Hunt, HuntHit, Session
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService

MAX_CANDIDATES = 20


class AnalyticsService(BaseWorkspaceService):
    service_name = "analytics"

    async def health(self) -> AnalyticsHealth:
        client = get_telemetry_client()
        counts = dict(
            (
                await self.session.execute(
                    select(Hunt.status, func.count())
                    .where(
                        Hunt.workspace_id == self.workspace_id,
                        Hunt.status.in_([HuntStatus.QUEUED, HuntStatus.FAILED]),
                    )
                    .group_by(Hunt.status)
                )
            )
            .tuples()
            .all()
        )
        out = AnalyticsHealth(
            enabled=client is not None,
            hunt_lookback_days=config.DECOY__HUNT_LOOKBACK_DAYS,
            hunts_queued=counts.get(HuntStatus.QUEUED, 0),
            hunts_failed=counts.get(HuntStatus.FAILED, 0),
        )
        if client is None:
            return out
        out.database = config.DECOY__CLICKHOUSE_DATABASE
        out.detectors_enabled = config.DECOY__DETECTORS_ENABLED
        try:
            out.window_rules = len(active_rules())
        except (OSError, ValueError) as exc:
            out.error = f"window rules: {exc}"
        model = configured_model()
        out.model_id = model.model_id if model else None
        try:
            out.version = await client.server_version()
            out.tables = [TelemetryTableStats.model_validate(r) for r in await client.table_stats()]
            out.reachable = True
        except TelemetryError as exc:
            out.error = str(exc)
        return out

    async def list_hunts(
        self,
        params: CursorParams,
        *,
        st: HuntStatus | None = None,
        session_id: uuid.UUID | None = None,
        operation_id: uuid.UUID | None = None,
    ) -> CursorPage[HuntRead]:
        stmt = select(Hunt).where(Hunt.workspace_id == self.workspace_id)
        if st:
            stmt = stmt.where(Hunt.status == st)
        if session_id:
            stmt = stmt.where(Hunt.session_id == session_id)
        if operation_id:
            stmt = stmt.where(
                Hunt.session_id.in_(
                    select(Session.id).where(
                        Session.workspace_id == self.workspace_id,
                        Session.operation_id == operation_id,
                    )
                )
            )
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Hunt.created_at, id_col=Hunt.id, params=params
        )
        return CursorPage(items=[HuntRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def get_hunt(self, hunt_id: uuid.UUID) -> HuntDetail:
        hunt = await self.session.scalar(
            select(Hunt).where(Hunt.id == hunt_id, Hunt.workspace_id == self.workspace_id)
        )
        if hunt is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Hunt not found")
        hits = (
            await self.session.execute(
                select(HuntHit)
                .where(HuntHit.hunt_id == hunt.id, HuntHit.workspace_id == self.workspace_id)
                .order_by(
                    HuntHit.candidate_rank.asc().nulls_last(),
                    HuntHit.first_seen_at,
                    HuntHit.host_ip,
                    HuntHit.id,
                )
            )
        ).scalars()
        base = HuntRead.model_validate(hunt).model_dump()
        return HuntDetail(**base, hits=[HuntHitRead.model_validate(h) for h in hits])

    async def create_hunt(self, params: HuntCreate) -> HuntRead:
        """Queue (or re-run) the hunt of a session now."""
        if get_telemetry_client() is None:
            raise HTTPException(
                status.HTTP_409_CONFLICT, "Analytics is disabled (DECOY__CLICKHOUSE_URL unset)"
            )
        session = await self.session.scalar(
            select(Session).where(
                Session.id == params.session_id, Session.workspace_id == self.workspace_id
            )
        )
        if session is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Session not found")
        hunt, _ = await queue_session_hunt(
            self.session, session, trigger=HuntTrigger.MANUAL, force=True
        )
        if hunt.status == HuntStatus.RUNNING:
            raise HTTPException(status.HTTP_409_CONFLICT, "The hunt of this session is running")
        await self.session.flush()
        await record(self.session, self.role, "hunt.create", "hunt", hunt.id,
                     meta={"session_id": str(session.id)})  # fmt: skip
        await self.session.commit()
        await self.session.refresh(hunt)
        return HuntRead.model_validate(hunt)

    async def patient_zero(
        self, *, session_id: uuid.UUID | None, operation_id: uuid.UUID | None
    ) -> PatientZero:
        if (session_id is None) == (operation_id is None):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY, "Pass exactly one of session_id, operation_id"
            )
        if session_id is not None:
            sessions = select(Session.id).where(
                Session.workspace_id == self.workspace_id, Session.id == session_id
            )
        else:
            sessions = select(Session.id).where(
                Session.workspace_id == self.workspace_id, Session.operation_id == operation_id
            )
        hunts = list(
            (
                await self.session.execute(
                    select(Hunt)
                    .where(Hunt.workspace_id == self.workspace_id, Hunt.session_id.in_(sessions))
                    .order_by(Hunt.created_at, Hunt.id)
                )
            )
            .scalars()
            .all()
        )
        enabled = get_telemetry_client() is not None
        hunt_reads = [HuntRead.model_validate(h) for h in hunts]
        if not hunts:
            return PatientZero(status="pending" if enabled else "disabled")
        host = func.coalesce(func.nullif(HuntHit.host_ip, ""), HuntHit.hostname)
        first = func.min(HuntHit.first_seen_at)
        kind = cast(HuntHit.indicator_kind, String)
        rows = (
            await self.session.execute(
                select(
                    host.label("host"),
                    func.max(HuntHit.hostname),
                    first,
                    func.max(HuntHit.last_seen_at),
                    func.sum(HuntHit.count),
                    func.array_agg(aggregate_order_by(kind.distinct(), kind)),
                    func.array_agg(aggregate_order_by(HuntHit.hunt_id.distinct(), HuntHit.hunt_id)),
                )
                .where(
                    HuntHit.workspace_id == self.workspace_id,
                    HuntHit.hunt_id.in_([h.id for h in hunts]),
                    HuntHit.candidate_rank.is_not(None),
                )
                .group_by(host)
                .order_by(first, host)
                .limit(MAX_CANDIDATES)
            )
        ).all()
        candidates = [
            PatientZeroCandidate(
                host=r[0],
                hostname=r[1] or "",
                first_seen_at=r[2],
                last_seen_at=r[3],
                count=int(r[4] or 0),
                indicator_kinds=[IndicatorKind(k) for k in r[5]],
                hunt_ids=list(r[6]),
            )
            for r in rows
        ]
        if candidates:
            state = "found"
        elif all(h.status in (HuntStatus.DONE, HuntStatus.FAILED) for h in hunts):
            state = "none"
        else:
            state = "pending"
        return PatientZero(status=state, candidates=candidates, hunts=hunt_reads)

    async def list_findings(
        self,
        params: CursorParams,
        *,
        host: str | None = None,
        detector: DetectorKind | None = None,
    ) -> CursorPage[FindingRead]:
        stmt = select(AnalyticsFinding).where(AnalyticsFinding.workspace_id == self.workspace_id)
        if host:
            stmt = stmt.where(AnalyticsFinding.host == host)
        if detector:
            stmt = stmt.where(AnalyticsFinding.detector == detector)
        rows, nxt = await paginate(
            self.session,
            stmt,
            ts_col=AnalyticsFinding.created_at,
            id_col=AnalyticsFinding.id,
            params=params,
        )
        return CursorPage(items=[FindingRead.model_validate(r) for r in rows], next_cursor=nxt)
