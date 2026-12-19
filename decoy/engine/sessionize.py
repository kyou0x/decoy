# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Sessionization: actor key, credential lineage, and session assignment.

actor_key = sha256(workspace, src_ip, client class). The client class folds
UA families into `browser` (interactive) vs `tool` (everything programmatic:
HTTP libraries, SDKs, MCP clients, SSH clients), so one agent that talks HTTP,
AWS and MCP from the same IP stays one session, while a human browsing from
the same IP is a separate actor.

DNS queries come from recursive resolvers, not from the actor: their key is
(workspace, resolver IP, zone apex), and the resolver address is never added to
the session's `src_ips` (it must not be blocked, pushed or reported as an IOC).
"""

import hashlib
import uuid
from collections.abc import Sequence
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import SessionStatus
from decoy.db.models import Event, HoneynetCell, Session, new_uuid7
from decoy.engine.context import credential_digest, dns_apex, is_dns_query, sort_events
from decoy.engine.enrich import fingerprint_of
from decoy.engine.types import EventFingerprint, UserAgentFamily


def client_class(fp: EventFingerprint) -> str:
    if fp.ua_family == UserAgentFamily.BROWSER and not fp.ua_is_automation:
        return "browser"
    return "tool"


def actor_key(
    workspace_id: uuid.UUID, src_ip: str, fp: EventFingerprint, apex: str | None = None
) -> str:
    """`apex` (DNS queries only) replaces the client class: one session per resolver and zone."""
    tail = f"dns|{apex}" if apex is not None else client_class(fp)
    raw = f"{workspace_id}|{src_ip}|{tail}"
    return hashlib.sha256(raw.encode()).hexdigest()[:40]


async def cell_actor_key(db: AsyncSession, event: Event) -> str | None:
    """Actor of the honeynet cell that served or observed the event (`request.cell_id`).

    Cell events (forwarded HTTP/SSH, host telemetry) carry no reliable client class, so they
    join the session of the attacker the cell was allocated for instead of the address key.
    """
    raw = (event.request or {}).get("cell_id")
    if not raw:
        return None
    try:
        cell_id = uuid.UUID(str(raw))
    except ValueError:
        return None
    return await db.scalar(
        select(HoneynetCell.actor_key).where(
            HoneynetCell.id == cell_id, HoneynetCell.workspace_id == event.workspace_id
        )
    )


def lineage_key(event: Event) -> str | None:
    """Credential lineage (preferred) or canary lineage of one event."""
    if event.credential_used:
        return f"cred:{credential_digest(event.credential_used)}"
    if event.canary_id:
        return f"canary:{event.canary_id}"
    return None


def merge_lineage(current: str | None, event: Event) -> str | None:
    """Keep the first credential lineage; a canary lineage is replaced by a credential one."""
    new = lineage_key(event)
    if current is None:
        return new
    if current.startswith("canary:") and new and new.startswith("cred:"):
        return new
    return current


def group_sessions(
    events: Sequence[Event], workspace_id: uuid.UUID, gap_s: int = config.DECOY__SESSION_GAP_SECONDS
) -> list[list[Event]]:
    """Pure sessionization of an event list (tests, replay tooling)."""
    open_by_key: dict[str, list[Event]] = {}
    out: list[list[Event]] = []
    gap = timedelta(seconds=gap_s)
    for e in sort_events(events):
        key = actor_key(workspace_id, e.src_ip, fingerprint_of(e), dns_apex(e))
        current = open_by_key.get(key)
        if current is None or e.occurred_at - current[-1].occurred_at > gap:
            current = []
            open_by_key[key] = current
            out.append(current)
        current.append(e)
    return out


async def find_or_create_session(
    db: AsyncSession, event: Event, key: str, gap_s: int = config.DECOY__SESSION_GAP_SECONDS
) -> Session:
    """Session of the same actor whose time span is within `gap_s` of the event, else a new one.

    Closed sessions are reopened when a late event falls inside their gap (replays, clock skew).
    Caller holds the actor lock.
    """
    gap = timedelta(seconds=gap_s)
    at: datetime = event.occurred_at
    stmt = (
        select(Session)
        .where(
            Session.workspace_id == event.workspace_id,
            Session.actor_key == key,
            Session.last_seen_at >= at - gap,
            Session.first_seen_at <= at + gap,
        )
        .order_by(Session.last_seen_at.desc())
        .limit(1)
        .with_for_update()
    )
    session = (await db.execute(stmt)).scalar_one_or_none()
    if session is None:
        session = Session(
            id=new_uuid7(),
            workspace_id=event.workspace_id,
            actor_key=key,
            first_seen_at=at,
            last_seen_at=at,
            event_count=0,
            status=SessionStatus.ACTIVE,
            src_ips=[],
            decoy_ids=[],
            features={},
            scores={},
            score_explanations={},
            techniques=[],
            similar_session_ids=[],
        )
        db.add(session)
        await db.flush()
    return session


def attach_event(session: Session, event: Event) -> None:
    """Update session bookkeeping for a newly assigned event."""
    event.session_id = session.id
    session.first_seen_at = min(session.first_seen_at, event.occurred_at)
    session.last_seen_at = max(session.last_seen_at, event.occurred_at)
    session.event_count = (session.event_count or 0) + 1
    session.status = SessionStatus.ACTIVE
    if not is_dns_query(event) and event.src_ip not in (session.src_ips or []):
        session.src_ips = [*(session.src_ips or []), event.src_ip]
    if event.decoy_id and event.decoy_id not in (session.decoy_ids or []):
        session.decoy_ids = [*(session.decoy_ids or []), event.decoy_id]
    session.credential_lineage = merge_lineage(session.credential_lineage, event)
