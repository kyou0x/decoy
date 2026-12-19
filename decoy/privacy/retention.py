# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Per-workspace retention sweep: standard and employee telemetry classes (docs/privacy.md).

Runs hourly in the engine worker next to event partition maintenance. Each workspace is
swept in its own transaction under a try-lock, so worker replicas share the work. A
workspace under legal hold is skipped entirely. Never deleted, whatever the class:

- sessions with an open or acknowledged alert, their events and those alerts (an
  investigation is in progress; they follow their class again once the alert is closed);
- active sessions.

Classification is evaluated in SQL at sweep time, so changing the internal networks
applies to data already stored. A source is internal when it is inside
`internal_cidrs` or is already an address pseudonym (`ingest` mode).
"""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.audit.service import record
from decoy.auth.types import SYSTEM_ROLE
from decoy.db.models import Workspace
from decoy.engine.types import AlertScope, PrecisionSettings
from decoy.privacy.pseudonym import IP_PREFIX
from decoy.privacy.types import PrivacySettings, RetentionClass, RetentionPolicy

SWEEP_LOCK_KEY = 0x64637970
"""First key of `pg_try_advisory_xact_lock(key, hashtext(workspace_id))`."""
BATCH = 5000
MAX_BATCHES = 40
"""Per table, class and workspace in one sweep (200k rows); the rest goes next hour."""

_OPEN = "('open', 'acknowledged')"


def _internal_ip(col: str) -> str:
    # `pg_input_is_valid` (Postgres 16) guards the cast: sensors report what they saw.
    return (
        f"CASE WHEN pg_input_is_valid({col}, 'inet') "
        f"THEN CAST({col} AS inet) <<= ANY(CAST(:cidrs AS cidr[])) "
        f"ELSE {col} LIKE '{IP_PREFIX}%' END"
    )


_SESSION_INTERNAL = (
    "COALESCE((:actors AND s.known_actor_id IS NOT NULL) OR (cardinality(s.src_ips) > 0 "  # noqa: S608
    "AND NOT EXISTS (SELECT 1 FROM unnest(s.src_ips) AS u(ip) WHERE NOT ("
    + _internal_ip("u.ip")
    + "))), false)"
)
_EVENT_INTERNAL = (
    "COALESCE(("  # noqa: S608
    + _internal_ip("e.src_ip")
    + ") OR (:actors AND e.session_id IN (SELECT k.id FROM sessions k "
    "WHERE k.workspace_id = :ws AND k.known_actor_id IS NOT NULL)), false)"
)


def _cls(pred: str, cls: RetentionClass) -> str:
    return pred if cls is RetentionClass.EMPLOYEE else f"NOT {pred}"


# Statement templates; only the fixed fragments above are interpolated, never input.
def _alerts_sql(cls: RetentionClass) -> str:
    return (
        "DELETE FROM alerts WHERE id IN (SELECT a.id FROM alerts a "  # noqa: S608
        "LEFT JOIN sessions s ON s.id = a.session_id "
        f"WHERE a.workspace_id = :ws AND a.created_at < :cutoff AND a.status NOT IN {_OPEN} "
        f"AND {_cls(_SESSION_INTERNAL, cls)} LIMIT :n)"
    )


def _sessions_sql(cls: RetentionClass) -> str:
    return (
        "SELECT s.id FROM sessions s WHERE s.workspace_id = :ws "  # noqa: S608
        "AND s.status = 'closed' AND s.last_seen_at < :cutoff "
        f"AND {_cls(_SESSION_INTERNAL, cls)} AND NOT EXISTS (SELECT 1 FROM alerts a "
        f"WHERE a.session_id = s.id AND a.status IN {_OPEN}) LIMIT :n"
    )


_NOISE_SESSIONS_SQL = (
    "SELECT s.id FROM sessions s WHERE s.workspace_id = :ws "
    "AND s.status = 'closed' AND s.last_seen_at < :cutoff "
    "AND s.agent_fingerprint_id IS NULL "
    "AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.session_id = s.id) LIMIT :n"
)
"""Closed sessions that never alerted: under the `ai_only` scope, the ones without AI
evidence (decoy.engine.ai_evidence)."""


def _events_sql(cls: RetentionClass) -> str:
    return (
        "DELETE FROM events WHERE (id, occurred_at) IN (SELECT e.id, e.occurred_at "  # noqa: S608
        "FROM events e WHERE e.workspace_id = :ws AND e.occurred_at < :cutoff "
        f"AND {_cls(_EVENT_INTERNAL, cls)} AND NOT EXISTS (SELECT 1 FROM alerts a "
        f"WHERE a.session_id = e.session_id AND a.status IN {_OPEN}) LIMIT :n)"
    )


@dataclass(slots=True)
class WorkspacePurge:
    workspace_id: uuid.UUID
    counts: dict[str, int] = field(default_factory=dict)
    skipped: str | None = None
    """`legal_hold` or `locked` (another worker is sweeping it)."""

    def add(self, key: str, n: int) -> None:
        if n:
            self.counts[key] = self.counts.get(key, 0) + n


async def held_workspace_ids(db: AsyncSession) -> list[uuid.UUID]:
    """Workspaces under legal hold (partition drops must keep their rows)."""
    return list(
        await db.scalars(
            select(Workspace.id).where(Workspace.privacy_settings["legal_hold"].as_boolean())
        )
    )


async def _repeat(db: AsyncSession, sql: str, params: dict[str, Any]) -> int:
    total = 0
    for _ in range(MAX_BATCHES):
        n = (await db.execute(text(sql), params)).rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
        total += n
        if n < BATCH:
            break
    return total


async def _purge_sessions(
    db: AsyncSession, sql: str, params: dict[str, Any]
) -> tuple[int, int, int]:
    """Delete closed sessions of a class with their events and alerts."""
    sessions = events = alerts = 0
    for _ in range(MAX_BATCHES):
        ids = list((await db.execute(text(sql), params)).scalars())
        if not ids:
            break
        p = {"ws": params["ws"], "ids": ids}
        events += (
            await db.execute(
                text("DELETE FROM events WHERE workspace_id = :ws AND session_id = ANY(:ids)"), p
            )
        ).rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
        alerts += (
            await db.execute(
                text("DELETE FROM alerts WHERE workspace_id = :ws AND session_id = ANY(:ids)"), p
            )
        ).rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
        sessions += (
            await db.execute(text("DELETE FROM sessions WHERE id = ANY(:ids)"), {"ids": ids})
        ).rowcount or 0  # pyright: ignore[reportAttributeAccessIssue]
        if len(ids) < BATCH:
            break
    return sessions, events, alerts


async def _purge_class(
    db: AsyncSession,
    out: WorkspacePurge,
    cls: RetentionClass,
    policy: RetentionPolicy,
    base: dict[str, Any],
    now: datetime,
) -> None:
    def cutoff(days: int) -> dict[str, Any]:
        return {**base, "cutoff": now - timedelta(days=days), "n": BATCH}

    # Alerts first: their class comes from their session, which may be deleted below.
    if policy.alerts_days:
        out.add(f"{cls}.alerts", await _repeat(db, _alerts_sql(cls), cutoff(policy.alerts_days)))
    if policy.sessions_days:
        s, e, a = await _purge_sessions(db, _sessions_sql(cls), cutoff(policy.sessions_days))
        out.add(f"{cls}.sessions", s)
        out.add(f"{cls}.events", e)
        out.add(f"{cls}.alerts", a)
    if policy.events_days:
        out.add(f"{cls}.events", await _repeat(db, _events_sql(cls), cutoff(policy.events_days)))


@dataclass(frozen=True, slots=True)
class WorkspaceRef:
    id: uuid.UUID
    organization_id: uuid.UUID
    privacy_settings: dict[str, Any]
    precision_settings: dict[str, Any] | None = None


async def purge_workspace(
    db: AsyncSession, ws: WorkspaceRef, *, now: datetime | None = None
) -> WorkspacePurge:
    """Apply one workspace's retention classes. Commits."""
    now = now or datetime.now(UTC)
    out = WorkspacePurge(ws.id)
    settings = PrivacySettings.model_validate(ws.privacy_settings or {})
    if settings.legal_hold:
        out.skipped = "legal_hold"
        return out
    locked = await db.scalar(
        text("SELECT pg_try_advisory_xact_lock(:k, hashtext(:ws))"),
        {"k": SWEEP_LOCK_KEY, "ws": str(ws.id)},
    )
    if not locked:
        out.skipped = "locked"
        await db.rollback()
        return out
    base = {
        "ws": ws.id,
        "cidrs": settings.internal_cidrs,
        "actors": settings.known_actors_are_internal,
    }
    for cls in RetentionClass:
        await _purge_class(db, out, cls, settings.policy(cls), base, now)
    precision = PrecisionSettings.model_validate(ws.precision_settings or {})
    if precision.alert_scope is AlertScope.AI_ONLY and precision.noise_retention_hours:
        cutoff = now - timedelta(hours=precision.noise_retention_hours)
        s, e, _ = await _purge_sessions(
            db, _NOISE_SESSIONS_SQL, {"ws": ws.id, "cutoff": cutoff, "n": BATCH}
        )
        out.add("noise.sessions", s)
        out.add("noise.events", e)
    if out.counts:
        await record(
            db, SYSTEM_ROLE, "privacy.retention_purge", "workspace", ws.id,
            workspace_id=ws.id, organization_id=ws.organization_id, meta=dict(out.counts),
        )  # fmt: skip
    await db.commit()
    return out


async def purge_expired(db: AsyncSession, *, now: datetime | None = None) -> list[WorkspacePurge]:
    """Sweep every workspace (see the module docstring). Commits per workspace."""
    rows = await db.execute(
        select(
            Workspace.id,
            Workspace.organization_id,
            Workspace.privacy_settings,
            Workspace.precision_settings,
        ).order_by(Workspace.id)
    )
    workspaces = [WorkspaceRef(*r) for r in rows]
    await db.commit()
    return [await purge_workspace(db, ws, now=now) for ws in workspaces]
