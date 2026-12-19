# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Incidents, composed from existing rows (no incident table).

An incident is one of:

- `operation`: every operation the engine clustered (`decoy.engine.operations`). Members are
  the sessions whose `operation_id` points at it. Incident id = operation id.
- `alert_group`: a session with no operation that has at least one alert of severity `high`
  or `critical` whose status is not `false_positive` or `suppressed`. The session's alerts
  are the group. Incident id = session id.

Alerts whose session was deleted (`session_id` null) belong to no incident. Severity is the
highest severity of the incident's alerts (false positives and suppressed excluded), `low`
when there is none; status is `active` while any member session is active.
"""

import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import (
    ColumnElement,
    Integer,
    Select,
    and_,
    exists,
    func,
    literal,
    or_,
    select,
    text,
    union_all,
)

from decoy.alerts.schemas import AlertRead
from decoy.db.enums import (
    AlertStatus,
    Classification,
    IocType,
    ScoreName,
    SessionStatus,
    Severity,
)
from decoy.db.models import Alert, Decoy, Event, Ioc, Operation, Session
from decoy.engine.context import DecoyInfo
from decoy.engine.types import TechniqueHit
from decoy.events.schemas import EventRead
from decoy.incidents.schemas import (
    IncidentDecoy,
    IncidentDetail,
    IncidentKind,
    IncidentOrigin,
    IncidentRead,
    IncidentStatus,
)
from decoy.iocs.schemas import IocRead
from decoy.pagination import CursorPage, CursorParams, encode_cursor
from decoy.service import BaseWorkspaceService
from decoy.sessions.schemas import SessionRead
from decoy.threat_map.service import country_name, session_ip_countries

HIGH_SEVERITIES = (Severity.HIGH, Severity.CRITICAL)
IGNORED_STATUSES = (AlertStatus.FALSE_POSITIVE, AlertStatus.SUPPRESSED)
MAX_LIST_IPS = 20
MAX_LIST_TECHNIQUES = 10
MAX_SESSIONS = 100
MAX_TECHNIQUE_SESSIONS = 1000
MAX_EVENTS = 500
MAX_ALERTS = 200
MAX_IOCS = 100

# Tie-break for the dominant classification: the most actionable class wins.
_CLASS_PRIORITY = {
    Classification.AI_AGENT: 0,
    Classification.HUMAN: 1,
    Classification.SCRIPT: 2,
    Classification.UNKNOWN: 3,
    Classification.BACKGROUND_NOISE: 4,
}
_CLASS_LABEL = {
    Classification.AI_AGENT: "AI agent",
    Classification.HUMAN: "Human",
    Classification.SCRIPT: "Scripted",
    Classification.UNKNOWN: "Unclassified",
    Classification.BACKGROUND_NOISE: "Background noise",
}

_MALICIOUS = func.coalesce(Session.scores["malicious"].astext.cast(Integer), 0)
_KEY = func.coalesce(Session.operation_id, Session.id)

_ALERTS = text(
    """
    SELECT COALESCE(s.operation_id, s.id) AS key,
           max(a.severity) FILTER (WHERE a.status NOT IN ('false_positive', 'suppressed'))
               AS severity,
           count(*) FILTER (WHERE a.status NOT IN ('false_positive', 'suppressed')) AS alerts,
           count(*) FILTER (WHERE a.status = 'open') AS open_alerts,
           (array_agg(a.title ORDER BY a.severity DESC, a.created_at, a.id)
               FILTER (WHERE a.status NOT IN ('false_positive', 'suppressed')))[1] AS top_title
    FROM alerts a
    JOIN sessions s ON s.id = a.session_id
    WHERE a.workspace_id = :ws AND s.workspace_id = :ws
      AND (s.operation_id = ANY(CAST(:ops AS uuid[]))
           OR (s.operation_id IS NULL AND s.id = ANY(CAST(:grp AS uuid[]))))
    GROUP BY 1
    """
)

_DECOYS = text(
    """
    SELECT COALESCE(s.operation_id, s.id) AS key, count(DISTINCT d) AS decoys
    FROM sessions s CROSS JOIN LATERAL unnest(s.decoy_ids) AS d
    WHERE s.workspace_id = :ws
      AND (s.operation_id = ANY(CAST(:ops AS uuid[]))
           OR (s.operation_id IS NULL AND s.id = ANY(CAST(:grp AS uuid[]))))
    GROUP BY 1
    """
)


@dataclass(slots=True)
class _Members:
    """Session aggregates of one incident."""

    classes: Counter[Classification]
    sessions: int = 0
    events: int = 0
    live: bool = False
    score: int = 0


def _dominant(classes: Counter[Classification]) -> Classification:
    if not classes:
        return Classification.UNKNOWN
    return min(classes, key=lambda c: (-classes[c], _CLASS_PRIORITY[c]))


def _technique_ids(raw: list[Any]) -> list[str]:
    """Technique ids of `sessions.techniques` (TechniqueHit dicts) or `operations.techniques`."""
    out: list[str] = []
    for t in raw:
        tid = t.get("technique_id") if isinstance(t, dict) else t
        if isinstance(tid, str) and tid and tid not in out:
            out.append(tid)
    return out


def _merge_techniques(rows: list[list[Any]]) -> list[TechniqueHit]:
    merged: dict[tuple[str, str], TechniqueHit] = {}
    for raw in rows:
        for t in raw:
            hit = TechniqueHit.model_validate(t)
            key = (hit.technique_id, hit.source.value)
            prev = merged.get(key)
            if prev is None:
                merged[key] = hit.model_copy(update={"event_ids": hit.event_ids[:20]})
                continue
            merged[key] = prev.model_copy(
                update={
                    "count": prev.count + hit.count,
                    "first_seen_at": min(prev.first_seen_at, hit.first_seen_at),
                    "last_seen_at": max(prev.last_seen_at, hit.last_seen_at),
                    "event_ids": (prev.event_ids + hit.event_ids)[:20],
                }
            )
    return sorted(merged.values(), key=lambda h: (h.first_seen_at, h.technique_id))


class IncidentService(BaseWorkspaceService):
    service_name = "incidents"

    def _has_high_alert(self) -> ColumnElement[bool]:
        return exists().where(
            Alert.session_id == Session.id,
            Alert.workspace_id == self.workspace_id,
            Alert.severity.in_(HIGH_SEVERITIES),
            Alert.status.not_in(IGNORED_STATUSES),
        )

    def _keys(self, since: datetime | None, kind: IncidentKind | None) -> Select[Any, Any, Any]:
        """(id, kind, ts) of every incident, unordered."""
        ws = self.workspace_id
        ops = select(
            Operation.id.label("id"),
            literal(IncidentKind.OPERATION.value).label("kind"),
            Operation.last_seen_at.label("ts"),
        ).where(Operation.workspace_id == ws)
        grp = select(
            Session.id.label("id"),
            literal(IncidentKind.ALERT_GROUP.value).label("kind"),
            Session.last_seen_at.label("ts"),
        ).where(Session.workspace_id == ws, Session.operation_id.is_(None), self._has_high_alert())
        if since:
            ops = ops.where(Operation.last_seen_at >= since)
            grp = grp.where(Session.last_seen_at >= since)
        if kind is IncidentKind.OPERATION:
            u = ops.subquery()
        elif kind is IncidentKind.ALERT_GROUP:
            u = grp.subquery()
        else:
            u = union_all(ops, grp).subquery()
        return select(u.c.id, u.c.kind, u.c.ts)

    async def list_incidents(
        self, params: CursorParams, *, since: datetime | None, kind: IncidentKind | None
    ) -> CursorPage[IncidentRead]:
        """Incidents ordered by `last_seen_at` desc (keyset on `(last_seen_at, id)`)."""
        stmt = self._keys(since, kind)
        u = stmt.selected_columns
        if params.cursor is not None:
            c = params.cursor
            stmt = stmt.where(or_(u.ts < c.ts, and_(u.ts == c.ts, u.id < c.id)))
        stmt = stmt.order_by(u.ts.desc(), u.id.desc()).limit(params.limit + 1)
        rows = (await self.session.execute(stmt)).all()
        nxt = None
        if len(rows) > params.limit:
            rows = rows[: params.limit]
            nxt = encode_cursor(rows[-1].ts, rows[-1].id)
        items = await self._summaries([(r.id, IncidentKind(r.kind)) for r in rows])
        return CursorPage(items=items, next_cursor=nxt)

    async def _summaries(self, keys: list[tuple[uuid.UUID, IncidentKind]]) -> list[IncidentRead]:
        if not keys:
            return []
        ws = self.workspace_id
        ops_ids = [i for i, k in keys if k is IncidentKind.OPERATION]
        grp_ids = [i for i, k in keys if k is IncidentKind.ALERT_GROUP]
        member = or_(
            Session.operation_id.in_(ops_ids),
            and_(Session.operation_id.is_(None), Session.id.in_(grp_ids)),
        )
        members: dict[uuid.UUID, _Members] = {}
        for key, cls, n, events, live, score in await self.session.execute(
            select(
                _KEY,
                Session.classification,
                func.count(),
                func.coalesce(func.sum(Session.event_count), 0),
                func.bool_or(Session.status == SessionStatus.ACTIVE),
                func.max(_MALICIOUS),
            )
            .where(Session.workspace_id == ws, member)
            .group_by(_KEY, Session.classification)
        ):
            m = members.setdefault(key, _Members(classes=Counter()))
            m.classes[cls] += n
            m.sessions += n
            m.events += int(events)
            m.live = m.live or bool(live)
            m.score = max(m.score, int(score or 0))
        args = {"ws": ws, "ops": ops_ids, "grp": grp_ids}
        alerts = {r.key: r for r in await self.session.execute(_ALERTS, args)}
        decoys = {key: int(n) for key, n in await self.session.execute(_DECOYS, args)}
        ops = {
            o.id: o
            for o in await self.session.scalars(
                select(Operation).where(Operation.workspace_id == ws, Operation.id.in_(ops_ids))
            )
        }
        grp = {
            s.id: s
            for s in await self.session.scalars(
                select(Session).where(Session.workspace_id == ws, Session.id.in_(grp_ids))
            )
        }

        out: list[IncidentRead] = []
        for iid, kind in keys:
            m = members.get(iid) or _Members(classes=Counter())
            a = alerts.get(iid)
            cls = _dominant(m.classes)
            if kind is IncidentKind.OPERATION:
                op = ops[iid]
                first, last = op.first_seen_at, op.last_seen_at
                ips, techniques = op.src_ips, _technique_ids(op.techniques)
                noun = "session" if m.sessions == 1 else "sessions"
                title = f"{_CLASS_LABEL[cls]} operation across {m.sessions} {noun}"
            else:
                s = grp[iid]
                first, last = s.first_seen_at, s.last_seen_at
                ips, techniques = s.src_ips, _technique_ids(s.techniques)
                title = (a.top_title if a else None) or "High-severity alerts"
            out.append(
                IncidentRead(
                    id=iid,
                    kind=kind,
                    title=title,
                    severity=Severity(a.severity) if a and a.severity else Severity.LOW,
                    status=IncidentStatus.ACTIVE if m.live else IncidentStatus.CLOSED,
                    classification=cls,
                    score=m.score,
                    first_seen_at=first,
                    last_seen_at=last,
                    session_count=m.sessions,
                    event_count=m.events,
                    decoy_count=decoys.get(iid, 0),
                    alert_count=int(a.alerts) if a else 0,
                    open_alert_count=int(a.open_alerts) if a else 0,
                    src_ips=ips[:MAX_LIST_IPS],
                    techniques=techniques[:MAX_LIST_TECHNIQUES],
                )
            )
        return out

    async def get(self, incident_id: uuid.UUID) -> IncidentDetail:
        ws = self.workspace_id
        db = self.session
        op = await db.scalar(
            select(Operation).where(Operation.id == incident_id, Operation.workspace_id == ws)
        )
        member: ColumnElement[bool]
        if op is not None:
            kind = IncidentKind.OPERATION
            member = Session.operation_id == op.id
        else:
            found = await db.scalar(
                select(Session.id).where(
                    Session.id == incident_id,
                    Session.workspace_id == ws,
                    Session.operation_id.is_(None),
                    self._has_high_alert(),
                )
            )
            if found is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident not found")
            kind = IncidentKind.ALERT_GROUP
            member = Session.id == incident_id
        member = and_(Session.workspace_id == ws, member)
        (summary,) = await self._summaries([(incident_id, kind)])

        by_score = (_MALICIOUS.desc(), Session.last_seen_at.desc(), Session.id.desc())
        ranked = list(
            (
                await db.execute(
                    select(Session.id, Session.techniques)
                    .where(member)
                    .order_by(*by_score)
                    .limit(MAX_TECHNIQUE_SESSIONS)
                )
            ).all()
        )
        member_ids = [r.id for r in ranked]
        lead = await db.scalar(select(Session).where(member).order_by(*by_score).limit(1))
        if lead is None:  # an operation whose sessions all left it
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Incident has no sessions")
        narrated = await db.scalar(
            select(Session)
            .where(member, Session.narrative_details.is_not(None))
            .order_by(*by_score)
            .limit(1)
        )
        maxima = (
            await db.execute(
                select(
                    func.max(Session.intent),
                    *(
                        func.coalesce(func.max(Session.scores[n.value].astext.cast(Integer)), 0)
                        for n in ScoreName
                    ),
                ).where(member)
            )
        ).one()
        sessions = list(
            await db.scalars(
                select(Session)
                .where(member)
                .order_by(Session.first_seen_at, Session.id)
                .limit(MAX_SESSIONS)
            )
        )
        member_subq = select(Session.id).where(member)
        events = list(
            await db.scalars(
                select(Event)
                .where(Event.workspace_id == ws, Event.session_id.in_(member_subq))
                .order_by(Event.occurred_at.desc(), Event.id.desc())
                .limit(MAX_EVENTS)
            )
        )
        events.reverse()
        alerts = await db.scalars(
            select(Alert)
            .where(Alert.workspace_id == ws, Alert.session_id.in_(member_subq))
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(MAX_ALERTS)
        )
        decoys = list(
            await db.scalars(
                select(Decoy)
                .where(
                    Decoy.workspace_id == ws,
                    Decoy.id.in_(select(func.unnest(Session.decoy_ids)).where(member)),
                )
                .order_by(Decoy.name, Decoy.id)
            )
        )
        src_ips = sorted({ip for s in sessions for ip in s.src_ips} | set(summary.src_ips))
        iocs = await db.scalars(
            select(Ioc)
            .where(
                Ioc.workspace_id == ws,
                or_(
                    Ioc.session_id.in_(member_subq),
                    and_(Ioc.type.in_((IocType.IPV4, IocType.IPV6)), Ioc.value.in_(src_ips)),
                ),
            )
            .order_by(Ioc.last_seen_at.desc(), Ioc.id.desc())
            .limit(MAX_IOCS)
        )
        countries = await session_ip_countries(db, ws, member_ids)
        by_country: dict[str | None, list[str]] = {}
        for ip in sorted(countries):
            by_country.setdefault(countries[ip], []).append(ip)

        from decoy.engine.deception_store import handoff_issuers
        from decoy.engine.graph import build_workspace_graph

        issuers = await handoff_issuers(
            db, ws, (s.credential_lineage for s in sessions if s.credential_lineage)
        )
        graph = build_workspace_graph(
            sessions,
            events,
            decoys=[DecoyInfo.from_model(d) for d in decoys],
            handoff_issuers=issuers,
        )
        intent, *score_values = maxima
        return IncidentDetail.model_validate(
            {
                **summary.model_dump(exclude={"label"}),
                "operation_id": op.id if op else None,
                "lead_session_id": lead.id,
                "intent": intent,
                "scores": dict(zip((n.value for n in ScoreName), score_values, strict=True)),
                "score_explanations": lead.score_explanations,
                "scoring_version": lead.scoring_version,
                "narrative": narrated.narrative_details if narrated else None,
                "narrative_session_id": narrated.id if narrated else None,
                "prediction": lead.predicted_next,
                "techniques_detail": _merge_techniques([r.techniques for r in ranked]),
                "sessions": [SessionRead.model_validate(s) for s in sessions],
                "alerts": [AlertRead.model_validate(a) for a in alerts],
                "events": [EventRead.model_validate(e) for e in events],
                "decoys": [IncidentDecoy.model_validate(d) for d in decoys],
                "iocs": [IocRead.model_validate(i) for i in iocs],
                "origins": [
                    IncidentOrigin(country=cc, country_name=country_name(cc), src_ips=ips)
                    for cc, ips in sorted(
                        by_country.items(),
                        key=lambda kv: (kv[0] is None, -len(kv[1]), kv[0] or ""),
                    )
                ],
                "graph": graph,
                "evidence": op.evidence if op else [],
            }
        )
