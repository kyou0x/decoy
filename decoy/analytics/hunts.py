# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Patient-zero retro-hunts: when a session touches a decoy (or a DNS canary resolves), search
the telemetry of the lookback window for the session's indicators and rank the internal
hosts that matched by first sighting. The earliest candidate is patient zero.

Queue: one `hunts` row per session. `enqueue_hunts` creates it (or re-queues it when the
session's indicators changed); `run_hunts` claims queued rows with `SKIP LOCKED`, runs the
bounded queries of `decoy.analytics.queries.HUNT_QUERIES` and replaces the hunt's hits.
"""

import ipaddress
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from loguru import logger
from sqlalchemy import String, delete, func, select, update
from sqlalchemy import cast as sa_cast
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.analytics.clickhouse import TelemetryClient, TelemetryError, parse_datetime, tenants
from decoy.analytics.queries import HUNT_QUERIES
from decoy.analytics.types import HostCandidate, HuntIndicators, TelemetryHit
from decoy.db.enums import HuntStatus, HuntTrigger, IndicatorKind
from decoy.db.models import Decoy, Event, Hunt, HuntHit, Session

WEAK_KINDS = frozenset({IndicatorKind.USER_AGENT})
"""Matches that never make a host a candidate on their own (shared by many clients)."""
STALE_RUNNING = timedelta(minutes=10)
"""A hunt `running` this long belongs to a dead worker and is queued again."""
ENQUEUE_BATCH = 200
MAX_EVENT_VALUES = 8
DNS_CANARY_ACTION = "dns.query"

type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def networks(cidrs: Iterable[str]) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip())


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def in_networks(ip: str, nets: Sequence[Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in nets)


# --- Pure: indicators, hits, ranking ----------------------------------------------


def indicator_values(indicators: HuntIndicators, kind: IndicatorKind) -> list[str]:
    return {
        IndicatorKind.SRC_IP: indicators.src_ips,
        IndicatorKind.CANARY: indicators.canaries,
        IndicatorKind.DECOY_HOST: indicators.decoy_hosts,
        IndicatorKind.JA4: indicators.ja4,
        IndicatorKind.JA4H: indicators.ja4h,
        IndicatorKind.USER_AGENT: indicators.user_agents,
    }[kind]


def decoy_hostnames(decoy: Decoy) -> list[str]:
    """DNS names a decoy is reachable under (public material and config)."""
    pub = decoy.token_public or {}
    names = [pub.get("hostname"), pub.get("db_host"), pub.get("ssh_host"),
             (decoy.config or {}).get("hostname")]  # fmt: skip
    for url in (pub.get("url"), (decoy.config or {}).get("url")):
        if isinstance(url, str) and url:
            names.append(urlsplit(url).hostname)
    out = []
    for n in names:
        if not isinstance(n, str) or not n or n == "localhost" or n.endswith(".localhost"):
            continue
        try:
            ipaddress.ip_address(n)
        except ValueError:
            out.append(n)
    return out


def hit_from_row(kind: IndicatorKind, telemetry: str, row: dict[str, Any]) -> TelemetryHit:
    return TelemetryHit(
        kind=kind,
        telemetry=telemetry,
        indicator=str(row.get("indicator") or "")[:512],
        host_ip=str(row.get("host_ip") or "")[:64],
        hostname=str(row.get("hostname") or "")[:255],
        first_seen=parse_datetime(row["first_seen"]),
        last_seen=parse_datetime(row["last_seen"]),
        count=int(row.get("hits") or 0),
        detail=str(row.get("detail") or "")[:1000],
    )


def rank_hosts(
    hits: Sequence[TelemetryHit], internal: Sequence[Network], exclude: Sequence[Network]
) -> list[HostCandidate]:
    """Hosts of `hits`, earliest first. Candidates (internal, not excluded, matched by more
    than a User-Agent) get ranks 1..n; patient zero is rank 1. Ties break on the host key,
    so the order is deterministic."""
    groups: dict[str, list[TelemetryHit]] = {}
    for h in hits:
        key = h.host_ip or h.hostname
        if key:
            groups.setdefault(key, []).append(h)
    hosts: list[HostCandidate] = []
    for hs in groups.values():
        ordered = sorted(hs, key=lambda h: (h.first_seen, h.telemetry, h.indicator))
        host_ip = ordered[0].host_ip
        hostname = next((h.hostname for h in ordered if h.hostname), "")
        internal_host = in_networks(host_ip, internal) if host_ip else bool(hostname)
        excluded = bool(host_ip) and in_networks(host_ip, exclude)
        kinds = tuple(sorted({h.kind for h in hs}, key=lambda k: k.value))
        hosts.append(
            HostCandidate(
                host_ip=host_ip,
                hostname=hostname,
                first_seen=ordered[0].first_seen,
                last_seen=max(h.last_seen for h in hs),
                count=sum(h.count for h in hs),
                kinds=kinds,
                internal=internal_host,
                candidate=internal_host
                and not excluded
                and any(k not in WEAK_KINDS for k in kinds),
            )
        )
    hosts.sort(key=lambda c: (not c.candidate, c.first_seen, c.key))
    out: list[HostCandidate] = []
    rank = 0
    for c in hosts:
        if c.candidate:
            rank += 1
            c = replace(c, rank=rank)
        out.append(c)
    return out


async def search(
    client: TelemetryClient,
    indicators: HuntIndicators,
    *,
    workspace_id: uuid.UUID,
    start: datetime,
    end: datetime,
    max_rows: int,
) -> tuple[list[TelemetryHit], bool]:
    """Run every hunt query that has indicators; returns the hits and whether any query
    reached the row cap."""
    hits: list[TelemetryHit] = []
    truncated = False
    scope = {"tenants": tenants(workspace_id), "start": start, "end": end, "limit": max_rows}
    for q in HUNT_QUERIES:
        values = indicator_values(indicators, q.kind)
        if not values:
            continue
        rows = await client.query(q.sql, {**scope, "values": values}, max_rows=max_rows)
        truncated |= len(rows) >= max_rows
        hits.extend(
            hit_from_row(q.kind, q.telemetry, r)
            for r in rows
            if r.get("host_ip") or r.get("hostname")
        )
    return hits, truncated


# --- Planning and queue (Postgres) ---------------------------------------------------


async def plan_indicators(db: AsyncSession, session: Session) -> tuple[HuntIndicators, HuntTrigger]:
    """Indicators of a session: its addresses, the canaries and hostnames of the decoys it
    touched, and its client fingerprints."""
    decoys = (
        (await db.execute(select(Decoy).where(Decoy.id.in_(session.decoy_ids or []))))
        .scalars()
        .all()
    )
    canaries = [d.canary_id for d in decoys]
    hosts = [h for d in decoys for h in decoy_hostnames(d)]
    event_canaries = (
        await db.execute(
            select(Event.canary_id)
            .where(Event.session_id == session.id, Event.canary_id.is_not(None))
            .distinct()
            .limit(MAX_EVENT_VALUES)
        )
    ).scalars()
    canaries.extend(c for c in event_canaries if c)
    fp = Event.request["fingerprint"]
    ja4 = (
        await db.execute(
            select(fp["ja4"].astext)
            .where(Event.session_id == session.id, fp["ja4"].astext.is_not(None))
            .distinct()
            .limit(MAX_EVENT_VALUES)
        )
    ).scalars()
    ja4h = (
        await db.execute(
            select(fp["ja4h"].astext)
            .where(Event.session_id == session.id, fp["ja4h"].astext.is_not(None))
            .distinct()
            .limit(MAX_EVENT_VALUES)
        )
    ).scalars()
    dns_canary = await db.scalar(
        select(Event.id)
        .where(
            Event.session_id == session.id,
            Event.canary_hit,
            sa_cast(Event.action, String) == DNS_CANARY_ACTION,
        )
        .limit(1)
    )
    indicators = HuntIndicators(
        src_ips=list(session.src_ips or []),
        canaries=canaries,
        decoy_hosts=hosts,
        ja4=[v for v in ja4 if v],
        ja4h=[v for v in ja4h if v] + ([session.ja4h] if session.ja4h else []),
        user_agents=[session.user_agent] if session.user_agent else [],
    ).normalized()
    trigger = HuntTrigger.DNS_CANARY if dns_canary else HuntTrigger.DECOY_TOUCH
    return indicators, trigger


def window_start(session: Session) -> datetime:
    return session.first_seen_at - timedelta(days=config.DECOY__HUNT_LOOKBACK_DAYS)


async def queue_session_hunt(
    db: AsyncSession, session: Session, *, trigger: HuntTrigger | None = None, force: bool = False
) -> tuple[Hunt, bool]:
    """Create or refresh the hunt of `session`. Re-queued when the indicators changed (or
    `force`); returns `(hunt, queued)`. The caller commits."""
    indicators, planned_trigger = await plan_indicators(db, session)
    digest = indicators.digest()
    hunt = await db.scalar(
        select(Hunt).where(Hunt.workspace_id == session.workspace_id, Hunt.session_id == session.id)
    )
    now = datetime.now(UTC)
    if hunt is None:
        hunt = Hunt(
            workspace_id=session.workspace_id,
            session_id=session.id,
            trigger=trigger or planned_trigger,
            status=HuntStatus.QUEUED,
            indicators=indicators.model_dump(mode="json"),
            indicators_digest=digest,
            window_start=window_start(session),
            queued_at=now,
        )
        db.add(hunt)
        await db.flush()
        return hunt, True
    if hunt.status == HuntStatus.RUNNING:
        # Left untouched: the next sweep compares again once this run has finished.
        return hunt, False
    hunt.updated_at = now
    if digest == hunt.indicators_digest and not force:
        return hunt, False
    hunt.indicators = indicators.model_dump(mode="json")
    hunt.indicators_digest = digest
    hunt.window_start = window_start(session)
    hunt.trigger = trigger or hunt.trigger
    hunt.status = HuntStatus.QUEUED
    hunt.attempts = 0
    hunt.error = None
    hunt.queued_at = now
    return hunt, True


async def enqueue_hunts(db: AsyncSession, now: datetime | None = None) -> int:
    """Queue hunts of sessions that touched a decoy within the lookback window and have no
    hunt yet, or changed since their hunt was last checked. Returns hunts queued."""
    now = now or datetime.now(UTC)
    since = now - timedelta(days=config.DECOY__HUNT_LOOKBACK_DAYS)
    stmt = (
        select(Session)
        .outerjoin(
            Hunt, (Hunt.session_id == Session.id) & (Hunt.workspace_id == Session.workspace_id)
        )
        .where(
            func.cardinality(Session.decoy_ids) > 0,
            Session.last_seen_at >= since,
            Hunt.id.is_(None) | (Session.updated_at > Hunt.updated_at),
        )
        .order_by(Session.last_seen_at.desc())
        .limit(ENQUEUE_BATCH)
    )
    sessions = (await db.execute(stmt)).scalars().all()
    queued = 0
    for s in sessions:
        _, q = await queue_session_hunt(db, s)
        queued += q
    await db.commit()
    return queued


async def _claim(db: AsyncSession, now: datetime, batch: int) -> list[Hunt]:
    await db.execute(
        update(Hunt)
        .where(Hunt.status == HuntStatus.RUNNING, Hunt.started_at < now - STALE_RUNNING)
        .values(status=HuntStatus.QUEUED)
    )
    rows = (
        (
            await db.execute(
                select(Hunt)
                .where(Hunt.status == HuntStatus.QUEUED)
                .order_by(Hunt.queued_at, Hunt.id)
                .limit(batch)
                .with_for_update(skip_locked=True)
            )
        )
        .scalars()
        .all()
    )
    for h in rows:
        h.status = HuntStatus.RUNNING
        h.started_at = now
        h.attempts += 1
    await db.commit()
    return list(rows)


async def store_results(
    db: AsyncSession,
    hunt: Hunt,
    hits: Sequence[TelemetryHit],
    *,
    truncated: bool,
    end: datetime,
    internal: Sequence[Network],
    exclude: Sequence[Network],
) -> list[HostCandidate]:
    """Replace the hits of `hunt` and set its patient zero. The caller commits."""
    ranked = rank_hosts(hits, internal, exclude)
    by_key = {c.key: c for c in ranked}
    await db.execute(delete(HuntHit).where(HuntHit.hunt_id == hunt.id))
    for h in hits:
        host = by_key.get(h.host_ip or h.hostname)
        db.add(
            HuntHit(
                workspace_id=hunt.workspace_id,
                hunt_id=hunt.id,
                host_ip=h.host_ip,
                hostname=h.hostname or (host.hostname if host else ""),
                internal=bool(host and host.internal),
                candidate_rank=host.rank if host else None,
                indicator_kind=h.kind,
                indicator=h.indicator,
                telemetry=h.telemetry,
                first_seen_at=h.first_seen,
                last_seen_at=h.last_seen,
                count=h.count,
                detail=h.detail,
            )
        )
    first = next((c for c in ranked if c.rank == 1), None)
    hunt.status = HuntStatus.DONE
    hunt.window_end = end
    hunt.finished_at = datetime.now(UTC)
    hunt.error = None
    hunt.hit_count = len(hits)
    hunt.truncated = truncated
    hunt.patient_zero_host = (first.host_ip or first.hostname) if first else None
    hunt.patient_zero_first_seen = first.first_seen if first else None
    return ranked


async def run_hunts(
    db: AsyncSession, client: TelemetryClient, now: datetime | None = None, batch: int | None = None
) -> int:
    """Run up to `batch` queued hunts; returns how many finished (done or failed)."""
    now = now or datetime.now(UTC)
    internal = networks(config.DECOY__ANALYTICS_INTERNAL_CIDRS)
    exclude = networks(config.DECOY__ANALYTICS_EXCLUDE_CIDRS)
    finished = 0
    for hunt in await _claim(db, now, batch or config.DECOY__HUNT_BATCH):
        indicators = HuntIndicators.model_validate(hunt.indicators)
        end = datetime.now(UTC)
        try:
            hits, truncated = await search(
                client,
                indicators,
                workspace_id=hunt.workspace_id,
                start=hunt.window_start,
                end=end,
                max_rows=config.DECOY__CLICKHOUSE_MAX_ROWS,
            )
        except TelemetryError as exc:
            logger.warning("hunt {} failed: {}", hunt.id, exc)
            hunt.error = str(exc)[:2000]
            if hunt.attempts >= config.DECOY__HUNT_MAX_ATTEMPTS:
                hunt.status = HuntStatus.FAILED
                hunt.finished_at = datetime.now(UTC)
                finished += 1
            else:
                hunt.status = HuntStatus.QUEUED
            await db.commit()
            continue
        await store_results(
            db, hunt, hits, truncated=truncated, end=end, internal=internal, exclude=exclude
        )
        await db.commit()
        finished += 1
    return finished
