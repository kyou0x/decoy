# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DB side of agent deception: handoff resolution, fingerprint upsert, IOC upsert.

Pure logic lives in `decoy.engine.deception`; this module loads and writes rows.
Callers hold the session lock and commit.
"""

import uuid
from collections.abc import Iterable, Sequence
from datetime import timedelta
from typing import Any

from sqlalchemy import case, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from decoy.db.enums import IOC_VALID_DAYS, LureLayer
from decoy.db.models import AgentFingerprint, Event, HandoffCredential, Ioc, Session, new_uuid7
from decoy.engine.deception import (
    HANDOFF_LINEAGE_PREFIX,
    HandoffChainLink,
    HandoffRef,
    extract_iocs,
    fingerprint_parts,
    handoff_lookup_keys,
    session_claims,
    should_fingerprint,
)
from decoy.engine.types import IocCandidate, SessionFeatures

FINGERPRINT_LIST_MAX = 100
"""Cap on distinct objectives/tools kept per fingerprint."""


# --- Handoff (L3) ---------------------------------------------------------------


async def load_handoffs(
    db: AsyncSession, workspace_id: uuid.UUID, events: Iterable[Event]
) -> dict[str, HandoffRef]:
    """Handoff credentials presented by `events`, keyed by public_id.

    `issued_session_id` falls back to the session of the trigger event (and is persisted)
    when the handoff was issued after its trigger event had been sessionized.
    """
    keys: set[str] = set()
    for e in events:
        if e.credential_used:
            keys |= handoff_lookup_keys(e.credential_used)
    if not keys:
        return {}
    rows = (
        (
            await db.execute(
                select(HandoffCredential).where(
                    HandoffCredential.workspace_id == workspace_id,
                    HandoffCredential.public_id.in_(keys),
                )
            )
        )
        .scalars()
        .all()
    )
    out: dict[str, HandoffRef] = {}
    for h in rows:
        issued = h.issued_session_id
        if issued is None:
            issued = (
                await db.execute(select(Event.session_id).where(Event.id == h.trigger_event_id))
            ).scalar_one_or_none()
            if issued is not None:
                h.issued_session_id = issued
                await _set_issuer_lineage(db, issued, h.credential_lineage)
        out[h.public_id] = HandoffRef(
            h.id, h.credential_lineage, h.public_id, issued, h.chain_depth
        )
    return out


async def _set_issuer_lineage(db: AsyncSession, session_id: uuid.UUID, lineage: str) -> None:
    """Give the issuing session the lineage unless it already carries a handoff lineage
    (a session that used a chain credential keeps that one; like `link_handoff_issuance`)."""
    current = func.coalesce(Session.credential_lineage, "")
    await db.execute(
        update(Session)
        .where(Session.id == session_id, ~current.startswith(HANDOFF_LINEAGE_PREFIX))
        .values(credential_lineage=lineage)
    )


async def link_handoff_issuance(db: AsyncSession, event: Event, session: Session) -> None:
    """If `event` triggered a handoff, record the issuing session and its lineage."""
    rows = (
        (
            await db.execute(
                select(HandoffCredential).where(
                    HandoffCredential.workspace_id == event.workspace_id,
                    HandoffCredential.trigger_event_id == event.id,
                )
            )
        )
        .scalars()
        .all()
    )
    for h in rows:
        if h.issued_session_id is None:
            h.issued_session_id = session.id
        if not (session.credential_lineage or "").startswith(HANDOFF_LINEAGE_PREFIX):
            session.credential_lineage = h.credential_lineage


async def mark_handoff_use(
    db: AsyncSession, event: Event, session: Session, handoffs: dict[str, HandoffRef]
) -> None:
    """A session presenting a handoff credential takes its lineage; bump use stats."""
    if not event.credential_used:
        return
    ref = next(
        (handoffs[k] for k in handoff_lookup_keys(event.credential_used) if k in handoffs), None
    )
    if ref is None:
        return
    session.credential_lineage = ref.credential_lineage
    await db.execute(
        update(HandoffCredential)
        .where(HandoffCredential.id == ref.id)
        .values(
            use_count=HandoffCredential.use_count + 1,
            last_used_at=func.greatest(
                func.coalesce(HandoffCredential.last_used_at, event.occurred_at),
                event.occurred_at,
            ),
        )
    )


async def handoff_issuers(
    db: AsyncSession, workspace_id: uuid.UUID, lineages: Iterable[str]
) -> dict[str, uuid.UUID]:
    """`credential_lineage -> issued_session_id` for `build_*_graph(handoff_issuers=...)`."""
    wanted = {lin for lin in lineages if lin and lin.startswith(HANDOFF_LINEAGE_PREFIX)}
    if not wanted:
        return {}
    rows = await db.execute(
        select(HandoffCredential.credential_lineage, HandoffCredential.issued_session_id).where(
            HandoffCredential.workspace_id == workspace_id,
            HandoffCredential.credential_lineage.in_(wanted),
            HandoffCredential.issued_session_id.is_not(None),
        )
    )
    return {lin: sid for lin, sid in rows.all() if sid is not None}


async def handoff_chain(
    db: AsyncSession,
    workspace_id: uuid.UUID,
    session_ids: Iterable[uuid.UUID],
    lineages: Iterable[str | None],
) -> list[HandoffChainLink]:
    """Breadcrumb credentials issued to `session_ids` or used by them (`lineages`), for
    `build_*_graph(handoff_chain=...)`."""
    ids = set(session_ids)
    wanted = {lin for lin in lineages if lin and lin.startswith(HANDOFF_LINEAGE_PREFIX)}
    if not ids and not wanted:
        return []
    parent = aliased(HandoffCredential)
    rows = await db.execute(
        select(
            HandoffCredential.credential_lineage,
            parent.credential_lineage,
            HandoffCredential.target_decoy_id,
            HandoffCredential.issued_session_id,
            HandoffCredential.chain_depth,
        )
        .outerjoin(parent, parent.id == HandoffCredential.parent_id)
        .where(
            HandoffCredential.workspace_id == workspace_id,
            HandoffCredential.chain_depth > 0,
            or_(
                HandoffCredential.issued_session_id.in_(ids),
                HandoffCredential.credential_lineage.in_(wanted),
            ),
        )
    )
    return [HandoffChainLink(*r) for r in rows.all()]


# --- Fingerprint ------------------------------------------------------------------


def _merge_list(current: list[Any] | None, new: Sequence[str]) -> list[str]:
    merged = dict.fromkeys(str(v) for v in current or [])
    for v in new:
        merged.setdefault(v, None)
    return list(merged)[:FINGERPRINT_LIST_MAX]


async def _recompute_aggregates(db: AsyncSession, fingerprint_id: uuid.UUID) -> None:
    """Susceptibility, tokens and session_count summed from linked sessions (idempotent)."""
    fp = await db.get(AgentFingerprint, fingerprint_id)
    if fp is None:
        return
    rows = (
        (await db.execute(select(Session.features).where(Session.agent_fingerprint_id == fp.id)))
        .scalars()
        .all()
    )
    counts = dict.fromkeys((layer.value for layer in LureLayer), 0)
    tokens = 0
    for raw in rows:
        try:
            f = SessionFeatures.model_validate(raw or {})
        except ValueError:
            continue
        for layer, n in f.susceptibility.counts.model_dump().items():
            counts[layer] += int(n)
        tokens += f.tokens_burned_est
    fp.susceptibility = counts
    fp.tokens_burned_est = tokens
    fp.session_count = len(rows)


async def upsert_fingerprint(
    db: AsyncSession, session: Session, events: Sequence[Event]
) -> uuid.UUID | None:
    """Attribute an agent-like session to a fingerprint and refresh its aggregates.

    Called on any disclosure event and on session close. Idempotent: aggregates are
    recomputed from linked sessions, lists are unions.
    """
    if not events or not should_fingerprint(events, str(session.classification or "")):
        return session.agent_fingerprint_id
    parts = fingerprint_parts(events)
    claims = session_claims(events)
    first = min(e.occurred_at for e in events)
    last = max(e.occurred_at for e in events)
    values = {
        "id": new_uuid7(),
        "workspace_id": session.workspace_id,
        "fingerprint_key": parts.key(),
        "first_seen_at": first,
        "last_seen_at": last,
        "claimed_model": claims.model,
        "claimed_provider": claims.provider,
        "claimed_framework": claims.framework,
        "claimed_framework_version": claims.framework_version,
        "claimed_operator": claims.operator,
        "ja4h": parts.ja4h or None,
        "ua_family": parts.ua_family.value,
    }
    stmt = insert(AgentFingerprint).values(**values)
    ex = stmt.excluded
    t = AgentFingerprint
    stmt = stmt.on_conflict_do_update(
        constraint="uq_agent_fingerprints_ws_key",
        set_={
            "first_seen_at": func.least(t.first_seen_at, ex.first_seen_at),
            "last_seen_at": func.greatest(t.last_seen_at, ex.last_seen_at),
            "claimed_model": func.coalesce(ex.claimed_model, t.claimed_model),
            "claimed_provider": func.coalesce(ex.claimed_provider, t.claimed_provider),
            "claimed_framework": func.coalesce(ex.claimed_framework, t.claimed_framework),
            "claimed_framework_version": func.coalesce(
                ex.claimed_framework_version, t.claimed_framework_version
            ),
            "claimed_operator": func.coalesce(ex.claimed_operator, t.claimed_operator),
            "ja4h": func.coalesce(ex.ja4h, t.ja4h),
            "ua_family": ex.ua_family,
            "updated_at": func.now(),
        },
    ).returning(AgentFingerprint.id)
    fid = (await db.execute(stmt)).scalar_one()
    fp = await db.get(AgentFingerprint, fid, with_for_update=True, populate_existing=True)
    if fp is not None:
        fp.objectives = _merge_list(fp.objectives, claims.objectives)
        fp.tools = _merge_list(fp.tools, claims.tools)
    old = session.agent_fingerprint_id
    session.agent_fingerprint_id = fid
    await db.flush()
    await _recompute_aggregates(db, fid)
    if old is not None and old != fid:
        await _recompute_aggregates(db, old)
    await db.execute(
        update(Ioc)
        .where(Ioc.session_id == session.id, Ioc.agent_fingerprint_id.is_(None))
        .values(agent_fingerprint_id=fid)
    )
    return fid


# --- IOCs -------------------------------------------------------------------------


async def upsert_iocs(
    db: AsyncSession, workspace_id: uuid.UUID, cands: Sequence[IocCandidate]
) -> int:
    """Upsert candidates on (workspace_id, type, value); see `IocCandidate` for semantics."""
    for c in cands:
        stmt = insert(Ioc).values(
            id=new_uuid7(),
            workspace_id=workspace_id,
            type=c.type,
            value=c.value,
            first_seen_at=c.observed_at,
            last_seen_at=c.observed_at,
            valid_until=c.observed_at + timedelta(days=IOC_VALID_DAYS[c.type]),
            sighting_count=1,
            confidence=c.confidence,
            session_id=c.session_id,
            agent_fingerprint_id=c.agent_fingerprint_id,
        )
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            constraint="uq_iocs_ws_type_value",
            set_={
                "sighting_count": Ioc.sighting_count + 1,
                "first_seen_at": func.least(Ioc.first_seen_at, ex.first_seen_at),
                "last_seen_at": func.greatest(Ioc.last_seen_at, ex.last_seen_at),
                "confidence": func.greatest(Ioc.confidence, ex.confidence),
                "valid_until": func.greatest(Ioc.valid_until, ex.valid_until),
                # Sighted again after it expired: a state change integrations hear about.
                "state_changed_at": case(
                    (
                        (Ioc.valid_until <= ex.last_seen_at) & Ioc.revoked_at.is_(None),
                        func.now(),
                    ),
                    else_=Ioc.state_changed_at,
                ),
                "session_id": func.coalesce(ex.session_id, Ioc.session_id),
                "agent_fingerprint_id": func.coalesce(
                    ex.agent_fingerprint_id, Ioc.agent_fingerprint_id
                ),
                "updated_at": func.now(),
            },
        )
        await db.execute(stmt)
    return len(cands)


async def store_event_iocs(
    db: AsyncSession,
    event: Event,
    session: Session,
    handoffs: dict[str, HandoffRef],
    own_hosts: Iterable[str] = (),
) -> int:
    cands = extract_iocs(
        event,
        handoffs=handoffs,
        session_id=session.id,
        agent_fingerprint_id=session.agent_fingerprint_id,
        own_hosts=own_hosts,
    )
    return await upsert_iocs(db, event.workspace_id, cands)
