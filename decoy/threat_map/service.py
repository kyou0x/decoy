# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Threat map aggregates: recent activity by source country.

Source country of an address, first match wins: the engine's event fingerprint (`country`,
most frequent value over the address's events in the window), the newest GeoIP enrichment of
the address's IOC (`ioc_enrichments.result.data.country`, written by an enrich connector such
as the offline GeoIP one), else unknown. Coordinates come from the embedded Natural Earth
table in `decoy.threat_map.countries`; nothing is looked up over the network.

SQL reduces the window's events to one row per (address, session, decoy); Python folds those
rows into countries, sessions and decoys and truncates every list.
"""

import re
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import Classification, DecoyType, Severity
from decoy.db.models import Decoy
from decoy.service import BaseWorkspaceService
from decoy.threat_map.countries import COUNTRIES
from decoy.threat_map.schemas import (
    DecoyCount,
    TechniqueCount,
    ThreatMapRead,
    ThreatMapTotals,
    ThreatOrigin,
    ThreatSession,
)

DEFAULT_WINDOW = timedelta(hours=24)
MAX_WINDOW = timedelta(days=30)
MAX_ORIGINS = 100
MAX_RECENT = 30
MAX_TOP = 10
MAX_ORIGIN_TOP = 5
MAX_ORIGIN_IPS = 10

_CC = re.compile(r"[A-Z]{2}")

_ROWS = text(
    """
    WITH ev AS (
        SELECT src_ip, session_id, decoy_id, occurred_at,
               substring(upper(fingerprint->>'country') FROM '^[A-Z]{2}$') AS fp_cc
        FROM events
        WHERE workspace_id = :ws AND occurred_at >= :since
    ),
    ip AS (
        SELECT src_ip, mode() WITHIN GROUP (ORDER BY fp_cc) AS fp_cc
        FROM ev
        GROUP BY src_ip
    ),
    geo AS (
        SELECT ip.src_ip, COALESCE(ip.fp_cc, enr.cc) AS cc
        FROM ip
        LEFT JOIN LATERAL (
            SELECT upper(r.result->'data'->>'country') AS cc
            FROM ioc_enrichments r
            WHERE ip.fp_cc IS NULL
              AND r.workspace_id = :ws
              AND r.ioc_type IN ('ipv4', 'ipv6')
              AND r.value = ip.src_ip
              AND upper(r.result->'data'->>'country') ~ '^[A-Z]{2}$'
            ORDER BY r.fetched_at DESC
            LIMIT 1
        ) enr ON true
    ),
    grp AS (
        SELECT src_ip, session_id, decoy_id, count(*) AS n, max(occurred_at) AS last_at
        FROM ev
        GROUP BY src_ip, session_id, decoy_id
    ),
    sev AS (
        SELECT a.session_id, max(a.severity) AS severity
        FROM alerts a
        WHERE a.workspace_id = :ws
          AND a.status NOT IN ('false_positive', 'suppressed')
          AND a.session_id IN (SELECT session_id FROM grp)
        GROUP BY a.session_id
    )
    SELECT g.src_ip, g.session_id, g.decoy_id, g.n, g.last_at, geo.cc,
           s.status = 'active' AS live,
           CAST(s.classification AS text) AS classification,
           COALESCE(CAST(s.scores->>'malicious' AS numeric), 0) AS score,
           s.operation_id,
           CAST(sev.severity AS text) AS severity
    FROM grp g
    JOIN geo ON geo.src_ip = g.src_ip
    LEFT JOIN sessions s ON s.id = g.session_id AND s.workspace_id = :ws
    LEFT JOIN sev ON sev.session_id = g.session_id
    """
)

_TECHNIQUES = text(
    """
    SELECT s.id, t->>'technique_id' AS technique_id, t->>'name' AS name
    FROM sessions s CROSS JOIN LATERAL jsonb_array_elements(s.techniques) t
    WHERE s.workspace_id = :ws AND s.id = ANY(CAST(:ids AS uuid[]))
      AND COALESCE(t->>'technique_id', '') <> ''
    """
)


_SESSION_IPS = text(
    """
    WITH ip AS (
        SELECT src_ip,
               mode() WITHIN GROUP (
                   ORDER BY substring(upper(fingerprint->>'country') FROM '^[A-Z]{2}$')
               ) AS fp_cc
        FROM events
        WHERE workspace_id = :ws AND session_id = ANY(CAST(:ids AS uuid[]))
        GROUP BY src_ip
    )
    SELECT ip.src_ip, COALESCE(ip.fp_cc, enr.cc) AS cc
    FROM ip
    LEFT JOIN LATERAL (
        SELECT upper(r.result->'data'->>'country') AS cc
        FROM ioc_enrichments r
        WHERE ip.fp_cc IS NULL
          AND r.workspace_id = :ws
          AND r.ioc_type IN ('ipv4', 'ipv6')
          AND r.value = ip.src_ip
          AND upper(r.result->'data'->>'country') ~ '^[A-Z]{2}$'
        ORDER BY r.fetched_at DESC
        LIMIT 1
    ) enr ON true
    """
)


async def session_ip_countries(
    db: AsyncSession, workspace_id: uuid.UUID, session_ids: list[uuid.UUID]
) -> dict[str, str | None]:
    """Source address -> ISO country (or None) over all events of the given sessions, with
    the threat map's resolution order."""
    if not session_ids:
        return {}
    rows = await db.execute(_SESSION_IPS, {"ws": workspace_id, "ids": session_ids})
    return {ip: _country(cc) for ip, cc in rows}


def country_name(cc: str | None) -> str | None:
    known = COUNTRIES.get(cc) if cc else None
    return known[0] if known else None


@dataclass(slots=True)
class _Session:
    classification: Classification
    severity: Severity | None
    score: int
    live: bool
    operation_id: uuid.UUID | None
    last_at: datetime
    events: int = 0
    ips: Counter[str] = field(default_factory=Counter)
    decoys: Counter[uuid.UUID] = field(default_factory=Counter)
    countries: Counter[str | None] = field(default_factory=Counter)


@dataclass(slots=True)
class _Origin:
    country: str | None
    last_at: datetime
    events: int = 0
    sessions: set[uuid.UUID] = field(default_factory=set)
    ips: Counter[str] = field(default_factory=Counter)
    decoy_events: Counter[uuid.UUID] = field(default_factory=Counter)
    decoy_sessions: dict[uuid.UUID, set[uuid.UUID]] = field(default_factory=dict)


def _country(raw: str | None) -> str | None:
    return raw if raw and _CC.fullmatch(raw) else None


def _later(a: datetime, b: datetime) -> datetime:
    return b if b > a else a


def _place(cc: str | None) -> tuple[str | None, float | None, float | None]:
    known = COUNTRIES.get(cc) if cc else None
    return known if known else (None, None, None)


class ThreatMapService(BaseWorkspaceService):
    service_name = "threat_map"

    async def get(self, since: datetime | None) -> ThreatMapRead:
        now = datetime.now(UTC)
        since = max(since or now - DEFAULT_WINDOW, now - MAX_WINDOW)
        rows = (await self.session.execute(_ROWS, {"ws": self.workspace_id, "since": since})).all()

        origins: dict[str | None, _Origin] = {}
        sessions: dict[uuid.UUID, _Session] = {}
        all_ips: set[str] = set()
        global_decoy_events: Counter[uuid.UUID] = Counter()
        global_decoy_sessions: dict[uuid.UUID, set[uuid.UUID]] = {}
        events = unknown_events = 0
        for r in rows:
            cc = _country(r.cc)
            n = int(r.n)
            events += n
            if cc is None:
                unknown_events += n
            all_ips.add(r.src_ip)
            o = origins.get(cc) or origins.setdefault(cc, _Origin(cc, r.last_at))
            o.events += n
            o.last_at = _later(o.last_at, r.last_at)
            o.ips[r.src_ip] += n
            if r.decoy_id is not None:
                o.decoy_events[r.decoy_id] += n
                global_decoy_events[r.decoy_id] += n
            if r.session_id is None or r.classification is None:
                continue  # not sessionized yet
            o.sessions.add(r.session_id)
            if r.decoy_id is not None:
                o.decoy_sessions.setdefault(r.decoy_id, set()).add(r.session_id)
                global_decoy_sessions.setdefault(r.decoy_id, set()).add(r.session_id)
            s = sessions.get(r.session_id)
            if s is None:
                s = sessions[r.session_id] = _Session(
                    classification=Classification(r.classification),
                    severity=Severity(r.severity) if r.severity else None,
                    score=int(r.score),
                    live=bool(r.live),
                    operation_id=r.operation_id,
                    last_at=r.last_at,
                )
            s.events += n
            s.last_at = _later(s.last_at, r.last_at)
            s.ips[r.src_ip] += n
            s.countries[cc] += n
            if r.decoy_id is not None:
                s.decoys[r.decoy_id] += n

        techniques = await self._techniques(list(sessions))
        decoys = await self._decoys(list(global_decoy_events))
        tech_names = {tid: name for per in techniques.values() for tid, name in per.items()}

        def tech_top(ids: set[uuid.UUID], k: int) -> list[TechniqueCount]:
            c: Counter[str] = Counter()
            for sid in ids:
                c.update(techniques.get(sid, {}).keys())
            top = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:k]
            return [
                TechniqueCount(technique_id=t, name=tech_names.get(t), sessions=n) for t, n in top
            ]

        def decoy_top(
            ev: Counter[uuid.UUID], sess: dict[uuid.UUID, set[uuid.UUID]], k: int
        ) -> list[DecoyCount]:
            ranked = sorted(
                (d for d in ev if d in decoys), key=lambda d: (-ev[d], decoys[d][0], str(d))
            )
            return [
                DecoyCount(
                    decoy_id=d,
                    name=decoys[d][0],
                    type=decoys[d][1],
                    events=ev[d],
                    sessions=len(sess.get(d, ())),
                )
                for d in ranked[:k]
            ]

        def by_class(ids: set[uuid.UUID]) -> dict[Classification, int]:
            return dict(Counter(sessions[i].classification for i in ids))

        def by_sev(ids: set[uuid.UUID]) -> dict[Severity, int]:
            return dict(Counter(sev for i in ids if (sev := sessions[i].severity) is not None))

        ranked = sorted(
            origins.values(), key=lambda o: (-o.events, o.country is None, o.country or "")
        )
        out_origins: list[ThreatOrigin] = []
        for o in ranked[:MAX_ORIGINS]:
            name, lat, lng = _place(o.country)
            out_origins.append(
                ThreatOrigin(
                    country=o.country,
                    country_name=name,
                    lat=lat,
                    lng=lng,
                    events=o.events,
                    sessions=len(o.sessions),
                    live_sessions=sum(1 for i in o.sessions if sessions[i].live),
                    src_ip_count=len(o.ips),
                    src_ips=[
                        ip
                        for ip, _ in sorted(o.ips.items(), key=lambda kv: (-kv[1], kv[0]))[
                            :MAX_ORIGIN_IPS
                        ]
                    ],
                    by_classification=by_class(o.sessions),
                    by_severity=by_sev(o.sessions),
                    max_score=max((sessions[i].score for i in o.sessions), default=0),
                    techniques=tech_top(o.sessions, MAX_ORIGIN_TOP),
                    decoys=decoy_top(o.decoy_events, o.decoy_sessions, MAX_ORIGIN_TOP),
                    last_seen_at=o.last_at,
                )
            )

        recent: list[ThreatSession] = []
        newest = sorted(sessions.items(), key=lambda kv: (kv[1].last_at, kv[0]), reverse=True)
        for sid, cur in newest[:MAX_RECENT]:
            ips, ccs, hits = cur.ips, cur.countries, cur.decoys
            cc = max(ccs, key=lambda c: (ccs[c], c or ""))
            _, lat, lng = _place(cc)
            top = max(hits, key=lambda d: (hits[d], str(d)), default=None)
            decoy = decoys.get(top) if top is not None else None
            recent.append(
                ThreatSession(
                    session_id=sid,
                    src_ip=max(ips, key=lambda a: (ips[a], a)),
                    country=cc,
                    lat=lat,
                    lng=lng,
                    classification=cur.classification,
                    severity=cur.severity,
                    score=cur.score,
                    live=cur.live,
                    events=cur.events,
                    decoy_name=decoy[0] if decoy else None,
                    operation_id=cur.operation_id,
                    last_seen_at=cur.last_at,
                )
            )

        all_sessions = set(sessions)
        return ThreatMapRead(
            since=since,
            generated_at=now,
            totals=ThreatMapTotals(
                events=events,
                sessions=len(sessions),
                live_sessions=sum(1 for s in sessions.values() if s.live),
                src_ips=len(all_ips),
                countries=sum(1 for cc in origins if cc is not None),
                unknown_events=unknown_events,
            ),
            by_classification=by_class(all_sessions),
            by_severity=by_sev(all_sessions),
            origins=out_origins,
            origin_count=len(origins),
            techniques=tech_top(all_sessions, MAX_TOP),
            decoys=decoy_top(global_decoy_events, global_decoy_sessions, MAX_TOP),
            recent=recent,
        )

    async def _techniques(self, ids: list[uuid.UUID]) -> dict[uuid.UUID, dict[str, str | None]]:
        """Session id -> technique id -> name."""
        out: dict[uuid.UUID, dict[str, str | None]] = {}
        if not ids:
            return out
        rows = await self.session.execute(_TECHNIQUES, {"ws": self.workspace_id, "ids": ids})
        for sid, tid, name in rows:
            out.setdefault(sid, {})[tid] = name
        return out

    async def _decoys(self, ids: list[uuid.UUID]) -> dict[uuid.UUID, tuple[str, DecoyType]]:
        if not ids:
            return {}
        rows = await self.session.execute(
            select(Decoy.id, Decoy.name, Decoy.type).where(
                Decoy.workspace_id == self.workspace_id, Decoy.id.in_(ids)
            )
        )
        return {i: (name, t) for i, name, t in rows}
