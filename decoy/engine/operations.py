# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation clustering: sessions of one operator across addresses and time.

Deterministic (roadmap rule 4): fixed weights, ordered inputs, and every link carries the
signals that made it. Two sessions are linked when their shared signals reach
`LINK_THRESHOLD` (weights in tenths):

| Signal | Weight | Meaning |
|---|---|---|
| `handoff_lineage` | 10 | same L3 handoff credential (issued to or used by both sessions) |
| `shared_address` | 6 | a source address in common |
| `decoy_credential` | 5 | same decoy credential presented by both |
| `same_network` | 3 | same /24 (IPv4) or /48 (IPv6), no address in common |
| `agent_fingerprint` | 3 | same attributed agent fingerprint |
| `ja4h` | 2 | same dominant JA4H |
| `user_agent` | 2 | same dominant User-Agent / client version |
| `timing` | 2 | active within an hour of each other |

A link needs an anchor (a handoff or decoy credential lineage, a shared address or a
shared network), so tooling and timing alone never join sessions from unrelated
networks (two people running the same agent framework are not one operation).
Known-actor and background-noise sessions are left out. Membership is sticky: a session
keeps its operation when the sessions that linked it age out of the window; components
that span operations merge into the largest one.
"""

import ipaddress
import uuid
from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

from loguru import logger
from pydantic import BaseModel
from sqlalchemy import Integer, delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import Classification
from decoy.db.models import Event, HandoffCredential, Operation, Session, new_uuid7
from decoy.engine.deception import HANDOFF_LINEAGE_PREFIX

WINDOW = timedelta(days=14)
"""Sessions seen in this window are (re)clustered each sweep."""
MAX_SESSIONS = 20_000
"""Most recent sessions per workspace per sweep."""
NEIGHBORS = 50
"""Each session is compared with this many later sessions of a shared bucket."""
TIMING_WINDOW = timedelta(hours=1)
LINK_THRESHOLD = 9
MAX_EVIDENCE = 50
MAX_IPS = 100


class LinkSignal(StrEnum):
    HANDOFF_LINEAGE = "handoff_lineage"
    SHARED_ADDRESS = "shared_address"
    DECOY_CREDENTIAL = "decoy_credential"
    SAME_NETWORK = "same_network"
    AGENT_FINGERPRINT = "agent_fingerprint"
    JA4H = "ja4h"
    USER_AGENT = "user_agent"
    TIMING = "timing"


WEIGHTS: dict[LinkSignal, int] = {
    LinkSignal.HANDOFF_LINEAGE: 10,
    LinkSignal.SHARED_ADDRESS: 6,
    LinkSignal.DECOY_CREDENTIAL: 5,
    LinkSignal.SAME_NETWORK: 3,
    LinkSignal.AGENT_FINGERPRINT: 3,
    LinkSignal.JA4H: 2,
    LinkSignal.USER_AGENT: 2,
    LinkSignal.TIMING: 2,
}


ANCHORS = frozenset(
    {
        LinkSignal.HANDOFF_LINEAGE,
        LinkSignal.DECOY_CREDENTIAL,
        LinkSignal.SHARED_ADDRESS,
        LinkSignal.SAME_NETWORK,
    }
)


class OperationLink(BaseModel):
    """Why two sessions belong to one operation (stored in `operations.evidence`)."""

    a: uuid.UUID
    b: uuid.UUID
    score: float
    """Sum of the signal weights, 0.9 and above links."""
    signals: list[LinkSignal]


def networks(ips: Sequence[str]) -> frozenset[str]:
    out: set[str] = set()
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        prefix = 24 if addr.version == 4 else 48
        out.add(str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False)))
    return frozenset(out)


@dataclass(frozen=True, slots=True)
class SessionSignals:
    id: uuid.UUID
    first_seen_at: datetime
    last_seen_at: datetime
    src_ips: frozenset[str] = frozenset()
    lineage: str | None = None
    decoy_credential: bool = False
    """The session presented a decoy credential (its `cred:` lineage is meaningful)."""
    fingerprint_id: uuid.UUID | None = None
    ja4h: str | None = None
    user_agent: str | None = None
    operation_id: uuid.UUID | None = None
    nets: frozenset[str] = field(default=frozenset())
    handoff_lineages: frozenset[str] = field(default=frozenset())
    """Handoff lineages issued to the session plus the one it used (its `lineage`). A
    breadcrumb chain issues a credential to a session that used another one."""

    @classmethod
    def build(cls, **kw: Any) -> "SessionSignals":
        ips = frozenset(kw.pop("src_ips", ()) or ())
        handoff = set(kw.pop("issued_lineages", ()) or ())
        lineage = kw.get("lineage")
        if lineage and lineage.startswith(HANDOFF_LINEAGE_PREFIX):
            handoff.add(lineage)
        return cls(
            src_ips=ips, nets=networks(sorted(ips)), handoff_lineages=frozenset(handoff), **kw
        )


def link(a: SessionSignals, b: SessionSignals) -> OperationLink | None:
    signals: list[LinkSignal] = []
    if a.handoff_lineages & b.handoff_lineages:
        signals.append(LinkSignal.HANDOFF_LINEAGE)
    elif (
        a.lineage
        and a.lineage == b.lineage
        and a.lineage.startswith("cred:")
        and a.decoy_credential
        and b.decoy_credential
    ):
        signals.append(LinkSignal.DECOY_CREDENTIAL)
    if a.src_ips & b.src_ips:
        signals.append(LinkSignal.SHARED_ADDRESS)
    elif a.nets & b.nets:
        signals.append(LinkSignal.SAME_NETWORK)
    if a.fingerprint_id and a.fingerprint_id == b.fingerprint_id:
        signals.append(LinkSignal.AGENT_FINGERPRINT)
    if a.ja4h and a.ja4h == b.ja4h:
        signals.append(LinkSignal.JA4H)
    if a.user_agent and a.user_agent == b.user_agent:
        signals.append(LinkSignal.USER_AGENT)
    if (
        a.first_seen_at <= b.last_seen_at + TIMING_WINDOW
        and b.first_seen_at <= a.last_seen_at + TIMING_WINDOW
    ):
        signals.append(LinkSignal.TIMING)
    if not ANCHORS.intersection(signals):
        return None
    score = sum(WEIGHTS[s] for s in signals)
    if score < LINK_THRESHOLD:
        return None
    lo, hi = sorted((a.id, b.id))
    return OperationLink(a=lo, b=hi, score=score / 10, signals=signals)


def _order(s: SessionSignals) -> tuple[datetime, uuid.UUID]:
    return (s.first_seen_at, s.id)


def candidate_pairs(
    sessions: Sequence[SessionSignals],
) -> Iterator[tuple[SessionSignals, SessionSignals]]:
    """Pairs sharing an anchor (lineage, address, network); each session meets its next
    `NEIGHBORS` bucket mates in time order, so big buckets stay linear."""
    buckets: dict[str, list[SessionSignals]] = defaultdict(list)
    for s in sessions:
        keys = {f"a:{ip}" for ip in s.src_ips} | {f"n:{n}" for n in s.nets}
        keys |= {f"l:{lin}" for lin in s.handoff_lineages}
        if s.lineage and s.decoy_credential and s.lineage.startswith("cred:"):
            keys.add(f"l:{s.lineage}")
        for k in keys:
            buckets[k].append(s)
    seen: set[tuple[uuid.UUID, uuid.UUID]] = set()
    for k in sorted(buckets):
        members = sorted(buckets[k], key=_order)
        for i, a in enumerate(members):
            for b in members[i + 1 : i + 1 + NEIGHBORS]:
                pair = (a.id, b.id) if a.id < b.id else (b.id, a.id)
                if pair not in seen:
                    seen.add(pair)
                    yield a, b


@dataclass(slots=True)
class Component:
    sessions: list[SessionSignals]
    links: list[OperationLink]
    operation_ids: list[uuid.UUID]


def cluster(sessions: Sequence[SessionSignals]) -> list[Component]:
    """Connected components of linked sessions (plus current operation membership).
    Only components with two or more sessions or an existing operation are returned."""
    parent = {s.id: s.id for s in sessions}

    def root(x: uuid.UUID) -> uuid.UUID:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x: uuid.UUID, y: uuid.UUID) -> None:
        rx, ry = root(x), root(y)
        if rx != ry:
            parent[max(rx, ry)] = min(rx, ry)

    links: list[OperationLink] = []
    for a, b in candidate_pairs(sessions):
        if (lk := link(a, b)) is not None:
            links.append(lk)
            union(a.id, b.id)
    first_of_op: dict[uuid.UUID, uuid.UUID] = {}
    for s in sessions:
        if s.operation_id is not None:
            union(s.id, first_of_op.setdefault(s.operation_id, s.id))
    groups: dict[uuid.UUID, list[SessionSignals]] = defaultdict(list)
    for s in sessions:
        groups[root(s.id)].append(s)
    by_root: dict[uuid.UUID, list[OperationLink]] = defaultdict(list)
    for lk in links:
        by_root[root(lk.a)].append(lk)
    out = []
    for r, members in groups.items():
        ops = sorted({s.operation_id for s in members if s.operation_id is not None})
        if len(members) < 2 and not ops:
            continue
        out.append(
            Component(
                sessions=sorted(members, key=_order),
                links=sorted(by_root[r], key=lambda lk: (-lk.score, lk.a, lk.b)),
                operation_ids=ops,
            )
        )
    return sorted(out, key=lambda c: _order(c.sessions[0]))


def merge_evidence(old: Sequence[Any], new: Sequence[OperationLink]) -> list[dict[str, Any]]:
    pairs: dict[tuple[str, str], dict[str, Any]] = {
        (str(e["a"]), str(e["b"])): e for e in old if isinstance(e, dict)
    }
    for lk in new:
        pairs[(str(lk.a), str(lk.b))] = lk.model_dump(mode="json")
    ranked = sorted(pairs.values(), key=lambda e: (-float(e["score"]), str(e["a"]), str(e["b"])))
    return ranked[:MAX_EVIDENCE]


def dominant_user_agent(events: Sequence[Event]) -> str | None:
    """Most frequent non-empty User-Agent; ties go to the earliest seen."""
    values = [e.user_agent for e in sorted(events, key=lambda e: e.occurred_at) if e.user_agent]
    if not values:
        return None
    counted = Counter(values)
    best = max(counted.values())
    return next(v for v in values if counted[v] == best)


# --- Persistence -------------------------------------------------------------------


async def _refresh(db: AsyncSession, ids: set[uuid.UUID]) -> None:
    """Recompute aggregates; an operation left with fewer than two sessions is dissolved."""
    if not ids:
        return
    rows = (
        await db.execute(
            select(
                Session.operation_id,
                Session.first_seen_at,
                Session.last_seen_at,
                Session.src_ips,
                Session.techniques,
                Session.scores["malicious"].astext.cast(Integer),
            ).where(Session.operation_id.in_(ids))
        )
    ).all()
    members: dict[uuid.UUID | None, list[Any]] = defaultdict(list)
    for r in rows:
        members[r[0]].append(r)
    ops = list(await db.scalars(select(Operation).where(Operation.id.in_(ids))))
    for op in ops:
        rs = members.get(op.id, [])
        if len(rs) < 2:
            await db.execute(update(Session).where(Session.operation_id == op.id).values(
                operation_id=None
            ))  # fmt: skip
            await db.delete(op)
            continue
        ips = sorted({ip for r in rs for ip in r[3]})
        techniques = sorted(
            {
                str(t["technique_id"])
                for r in rs
                for t in r[4] or []
                if isinstance(t, dict) and t.get("technique_id")
            }
        )
        values = {
            "session_count": len(rs),
            "first_seen_at": min(r[1] for r in rs),
            "last_seen_at": max(r[2] for r in rs),
            "src_ips": ips[:MAX_IPS],
            "techniques": techniques,
            "max_malicious": max((r[5] or 0) for r in rs),
        }
        for k, v in values.items():
            if getattr(op, k) != v:
                setattr(op, k, v)


async def _cluster_workspace(db: AsyncSession, workspace_id: uuid.UUID, now: datetime) -> int:
    lock = func.pg_try_advisory_xact_lock(func.hashtextextended(f"decoy:ops:{workspace_id}", 0))
    if not await db.scalar(select(lock)):
        await db.rollback()
        return 0  # another worker is clustering this workspace
    rows = (
        await db.execute(
            select(
                Session.id,
                Session.first_seen_at,
                Session.last_seen_at,
                Session.src_ips,
                Session.credential_lineage,
                Session.features["decoy_credentials_used"].astext.cast(Integer),
                Session.agent_fingerprint_id,
                Session.ja4h,
                Session.user_agent,
                Session.operation_id,
                Session.classification,
                Session.known_actor_id,
            )
            .where(Session.workspace_id == workspace_id, Session.last_seen_at >= now - WINDOW)
            .order_by(Session.last_seen_at.desc())
            .limit(MAX_SESSIONS)
        )
    ).all()
    touched: set[uuid.UUID] = {r.operation_id for r in rows if r.operation_id}
    changes = 0
    excluded = [
        r.id
        for r in rows
        if r.operation_id
        and (r.classification == Classification.BACKGROUND_NOISE or r.known_actor_id)
    ]
    if excluded:
        await db.execute(update(Session).where(Session.id.in_(excluded)).values(operation_id=None))
        changes += len(excluded)
    issued: dict[uuid.UUID, set[str]] = defaultdict(set)
    for sid, lineage in await db.execute(
        select(Session.id, HandoffCredential.credential_lineage)
        .join(Session, Session.id == HandoffCredential.issued_session_id)
        .where(Session.workspace_id == workspace_id, Session.last_seen_at >= now - WINDOW)
    ):
        issued[sid].add(lineage)
    eligible = [
        SessionSignals.build(
            id=r.id,
            first_seen_at=r.first_seen_at,
            last_seen_at=r.last_seen_at,
            src_ips=r.src_ips,
            lineage=r.credential_lineage,
            decoy_credential=bool(r[5]),
            fingerprint_id=r.agent_fingerprint_id,
            ja4h=r.ja4h,
            user_agent=r.user_agent,
            operation_id=r.operation_id,
            issued_lineages=issued.get(r.id, ()),
        )
        for r in rows
        if r.classification != Classification.BACKGROUND_NOISE and r.known_actor_id is None
    ]
    components = cluster(eligible)
    op_ids = {o for c in components for o in c.operation_ids}
    ops = {
        o.id: o
        for o in await db.scalars(select(Operation).where(Operation.id.in_(op_ids)))
    } if op_ids else {}  # fmt: skip
    for comp in components:
        known = [o for o in comp.operation_ids if o in ops]
        if known:
            keep = ops[min(known, key=lambda o: (-ops[o].session_count, o))]
            others = [o for o in known if o != keep.id]
            if others:
                moved = await db.execute(
                    update(Session).where(Session.operation_id.in_(others))
                    .values(operation_id=keep.id)
                )  # fmt: skip
                changes += moved.rowcount  # pyright: ignore[reportAttributeAccessIssue]
                evidence: list[Any] = list(keep.evidence)
                for o in others:
                    evidence += ops[o].evidence
                keep.evidence = merge_evidence(evidence, [])
                await db.execute(delete(Operation).where(Operation.id.in_(others)))
                touched.difference_update(others)
        else:
            keep = Operation(
                id=new_uuid7(),
                workspace_id=workspace_id,
                first_seen_at=comp.sessions[0].first_seen_at,
                last_seen_at=max(s.last_seen_at for s in comp.sessions),
            )
            db.add(keep)
            await db.flush()
            ops[keep.id] = keep
        missing = [s.id for s in comp.sessions if s.operation_id != keep.id]
        if missing:
            await db.execute(
                update(Session).where(Session.id.in_(missing)).values(operation_id=keep.id)
            )
            changes += len(missing)
        evidence = merge_evidence(keep.evidence, comp.links)
        if evidence != keep.evidence:
            keep.evidence = evidence
        touched.add(keep.id)
    await _refresh(db, touched)
    await db.commit()
    return changes


async def cluster_operations(db: AsyncSession, now: datetime | None = None) -> int:
    """One sweep over every workspace with recent sessions; returns membership changes."""
    now = now or datetime.now(UTC)
    workspaces = list(
        await db.scalars(
            select(Session.workspace_id).where(Session.last_seen_at >= now - WINDOW).distinct()
        )
    )
    await db.commit()
    changes = 0
    for ws in workspaces:
        try:
            changes += await _cluster_workspace(db, ws, now)
        except Exception:
            await db.rollback()
            logger.exception("operation clustering failed for workspace {}", ws)
    return changes
