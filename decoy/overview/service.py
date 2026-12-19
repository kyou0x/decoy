# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Overview aggregates, computed in SQL."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import BigInteger, Integer, func, select, text

from decoy.alerts.schemas import AlertRead
from decoy.db.enums import AlertStatus, Classification, DecoyStatus, SessionStatus
from decoy.db.models import AgentFingerprint, Alert, Decoy, Event, Session
from decoy.overview.schemas import (
    ClassificationCount,
    ClassificationTimeseriesPoint,
    OverviewKpis,
    OverviewRead,
    OverviewWindow,
    TimeseriesPoint,
    TopActor,
    TopDecoy,
)
from decoy.service import BaseWorkspaceService

_WINDOWS = {
    OverviewWindow.H24: timedelta(hours=24),
    OverviewWindow.D7: timedelta(days=7),
    OverviewWindow.D30: timedelta(days=30),
}

_TIMESERIES = text(
    """
    SELECT gs.bucket AS bucket, COALESCE(c.events, 0) AS events, COALESCE(c.hits, 0) AS hits
    FROM generate_series(
        date_trunc(CAST(:unit AS text), CAST(:since AS timestamptz)),
        date_trunc(CAST(:unit AS text), now()),
        CAST(:step AS interval)
    ) AS gs(bucket)
    LEFT JOIN (
        SELECT date_trunc(CAST(:unit AS text), occurred_at) AS b,
               count(*) AS events,
               count(*) FILTER (WHERE canary_hit) AS hits
        FROM events
        WHERE workspace_id = :ws AND occurred_at >= :since
        GROUP BY 1
    ) c ON c.b = gs.bucket
    ORDER BY gs.bucket
    """
)

_BY_CLASS = text(
    """
    SELECT gs.bucket AS bucket,
           COALESCE(sum(c.n) FILTER (WHERE c.cls = 'human'), 0) AS human,
           COALESCE(sum(c.n) FILTER (WHERE c.cls = 'script'), 0) AS script,
           COALESCE(sum(c.n) FILTER (WHERE c.cls = 'ai_agent'), 0) AS ai_agent,
           COALESCE(sum(c.n) FILTER (WHERE c.cls = 'unknown'), 0) AS unknown
    FROM generate_series(
        date_trunc(CAST(:unit AS text), CAST(:since AS timestamptz)),
        date_trunc(CAST(:unit AS text), now()),
        CAST(:step AS interval)
    ) AS gs(bucket)
    LEFT JOIN (
        SELECT date_trunc(CAST(:unit AS text), e.occurred_at) AS b,
               CAST(s.classification AS text) AS cls,
               count(*) AS n
        FROM events e JOIN sessions s ON s.id = e.session_id
        WHERE e.workspace_id = :ws AND e.occurred_at >= :since
        GROUP BY 1, 2
    ) c ON c.b = gs.bucket
    GROUP BY gs.bucket
    ORDER BY gs.bucket
    """
)


class OverviewService(BaseWorkspaceService):
    service_name = "overview"

    async def get(self, window: OverviewWindow) -> OverviewRead:
        ws = self.workspace_id
        db = self.session
        since = datetime.now(UTC) - _WINDOWS[window]
        unit, step = (
            ("hour", timedelta(hours=1))
            if window is OverviewWindow.H24
            else ("day", timedelta(days=1))
        )

        active_sessions = await db.scalar(
            select(func.count()).where(
                Session.workspace_id == ws, Session.status == SessionStatus.ACTIVE
            )
        )
        ai_sessions = await db.scalar(
            select(func.count()).where(
                Session.workspace_id == ws,
                Session.classification == Classification.AI_AGENT,
                Session.last_seen_at >= since,
            )
        )
        open_alerts = await db.scalar(
            select(func.count()).where(Alert.workspace_id == ws, Alert.status == AlertStatus.OPEN)
        )
        events_in_window = await db.scalar(
            select(func.count()).where(Event.workspace_id == ws, Event.occurred_at >= since)
        )
        active_decoys = await db.scalar(
            select(func.count()).where(Decoy.workspace_id == ws, Decoy.status == DecoyStatus.ACTIVE)
        )
        agents_fingerprinted = await db.scalar(
            select(func.count()).where(
                AgentFingerprint.workspace_id == ws, AgentFingerprint.last_seen_at >= since
            )
        )
        tokens_burned = await db.scalar(
            select(
                func.coalesce(
                    func.sum(Session.features["tokens_burned_est"].astext.cast(BigInteger)), 0
                )
            ).where(Session.workspace_id == ws, Session.last_seen_at >= since)
        )
        first = (
            select(
                Decoy.created_at.label("created_at"),
                func.min(Event.occurred_at).label("first_at"),
            )
            .join(Event, Event.decoy_id == Decoy.id)
            .where(Decoy.workspace_id == ws, Event.workspace_id == ws)
            .group_by(Decoy.id)
            .having(func.min(Event.occurred_at) >= since)
            .subquery()
        )
        median = await db.scalar(
            select(
                func.percentile_cont(0.5).within_group(
                    func.greatest(0, func.extract("epoch", first.c.first_at - first.c.created_at))
                )
            )
        )

        ts_rows = (
            await db.execute(_TIMESERIES, {"unit": unit, "step": step, "since": since, "ws": ws})
        ).all()

        by_class_rows = (
            await db.execute(_BY_CLASS, {"unit": unit, "step": step, "since": since, "ws": ws})
        ).all()

        cls_rows = (
            await db.execute(
                select(Session.classification, func.count())
                .where(Session.workspace_id == ws, Session.last_seen_at >= since)
                .group_by(Session.classification)
            )
        ).all()

        top_decoy_rows = (
            await db.execute(
                select(
                    Decoy.id,
                    Decoy.name,
                    Decoy.type,
                    Decoy.last_triggered_at,
                    func.count(Event.id).label("n"),
                )
                .join(Event, Event.decoy_id == Decoy.id)
                .where(
                    Decoy.workspace_id == ws, Event.workspace_id == ws, Event.occurred_at >= since
                )
                .group_by(Decoy.id)
                .order_by(func.count(Event.id).desc())
                .limit(5)
            )
        ).all()

        malicious = Session.scores["malicious"].astext.cast(Integer)
        actors = (
            await db.scalars(
                select(Session)
                .where(Session.workspace_id == ws, Session.last_seen_at >= since)
                .order_by(func.coalesce(malicious, 0).desc(), Session.last_seen_at.desc())
                .limit(5)
            )
        ).all()

        alerts = (
            await db.scalars(
                select(Alert)
                .where(Alert.workspace_id == ws)
                .order_by(Alert.created_at.desc(), Alert.id.desc())
                .limit(5)
            )
        ).all()

        return OverviewRead(
            window=window,
            kpis=OverviewKpis(
                active_sessions=active_sessions or 0,
                ai_agent_sessions=ai_sessions or 0,
                open_alerts=open_alerts or 0,
                median_time_to_first_trigger_s=float(median) if median is not None else None,
                events_in_window=events_in_window or 0,
                active_decoys=active_decoys or 0,
                agents_fingerprinted=agents_fingerprinted or 0,
                tokens_burned_est=int(tokens_burned or 0),
            ),
            events_timeseries=[
                TimeseriesPoint(bucket=r.bucket, events=r.events, canary_hits=r.hits)
                for r in ts_rows
            ],
            classification_breakdown=[
                ClassificationCount(classification=c, count=n) for c, n in cls_rows
            ],
            events_by_classification=[
                ClassificationTimeseriesPoint(
                    bucket=r.bucket,
                    human=int(r.human),
                    script=int(r.script),
                    ai_agent=int(r.ai_agent),
                    unknown=int(r.unknown),
                )
                for r in by_class_rows
            ],
            top_decoys=[
                TopDecoy(
                    decoy_id=r.id,
                    name=r.name,
                    type=r.type,
                    trigger_count=r.n,
                    last_triggered_at=r.last_triggered_at,
                )
                for r in top_decoy_rows
            ],
            top_actors=[
                TopActor(
                    session_id=s.id,
                    actor_key=s.actor_key,
                    classification=s.classification,
                    src_ip=s.src_ips[0] if s.src_ips else None,
                    malicious=int(s.scores.get("malicious", 0)),
                    ai_agent=int(s.scores.get("ai_agent", 0)),
                    event_count=s.event_count,
                    last_seen_at=s.last_seen_at,
                )
                for s in actors
            ],
            recent_alerts=[AlertRead.model_validate(a) for a in alerts],
        )
