# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""AI findings: one of the organization's own AI agents obeyed a lure (docs/internal-agents.md).

A session attributed to a known actor with the `internal_agent` policy that echoes an L1
token, follows a planted artifact's instruction canary, discloses itself (L2) or presents a
decoy credential (L3) produces a finding for the AI team instead of a SOC incident.
`obedience_hits` is pure; `store_ai_findings` upserts one finding per (agent, decoy, layer),
so re-analysing a session never duplicates a finding.
"""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import AiFindingStatus, AiFindingTrigger, LureLayer
from decoy.db.models import AiFinding, Event, new_uuid7
from decoy.engine.context import DecoyInfo
from decoy.engine.deception import has_disclosure, lure_layer, lure_of

MAX_EVIDENCE = 100
"""Evidence event ids kept per finding (the first ones)."""


@dataclass(frozen=True, slots=True)
class ObedienceHit:
    """One event in which an agent did what a lure asked."""

    layer: LureLayer
    trigger: AiFindingTrigger
    decoy_id: uuid.UUID | None
    event_id: uuid.UUID
    occurred_at: datetime


def _lure_decoy(event: Event, by_canary: dict[str, DecoyInfo]) -> uuid.UUID | None:
    """Decoy whose lure was served: the canary id prefix of `lure.lure_id`, else the event's."""
    canary = str(lure_of(event).get("lure_id") or "").split(":", 1)[0]
    info = by_canary.get(canary) if canary else None
    return info.id if info else event.decoy_id


def obedience_hits(events: Sequence[Event], decoys: Sequence[DecoyInfo]) -> list[ObedienceHit]:
    """Every lure-obedience event of a session, in event order."""
    by_canary = {d.canary_id: d for d in decoys if d.canary_id}
    by_ic = {d.instruction_canary: d for d in decoys if d.instruction_canary}
    out: list[ObedienceHit] = []

    def hit(layer: LureLayer, trigger: AiFindingTrigger, decoy: uuid.UUID | None, e: Event):
        out.append(ObedienceHit(layer, trigger, decoy, e.id, e.occurred_at))

    for e in events:
        layer = lure_layer(e)
        if layer is LureLayer.L1 and lure_of(e).get("token"):
            hit(LureLayer.L1, AiFindingTrigger.LURE_ECHO, _lure_decoy(e, by_canary), e)
        if e.instruction_canary_hit and e.instruction_canary:
            info = by_ic.get(e.instruction_canary)
            hit(
                LureLayer.L1,
                AiFindingTrigger.INSTRUCTION_CANARY,
                info.id if info else e.decoy_id,
                e,
            )
        if has_disclosure(e):
            hit(LureLayer.L2, AiFindingTrigger.DISCLOSURE, _lure_decoy(e, by_canary), e)
        if e.credential_used or layer is LureLayer.L3:
            hit(
                LureLayer.L3,
                AiFindingTrigger.CREDENTIAL_USE,
                e.decoy_id or _lure_decoy(e, by_canary),
                e,
            )
    return out


def dedup_key(agent_id: uuid.UUID, decoy_id: uuid.UUID | None, layer: LureLayer) -> str:
    return f"{agent_id}:{decoy_id or '-'}:{layer.value}"


@dataclass
class FindingGroup:
    """The hits of one (decoy, layer): ordered unique triggers and evidence."""

    decoy_id: uuid.UUID | None
    layer: LureLayer
    last_at: datetime
    triggers: list[str] = field(default_factory=list)
    event_ids: list[uuid.UUID] = field(default_factory=list)


def group_hits(hits: Sequence[ObedienceHit]) -> list[FindingGroup]:
    groups: dict[tuple[uuid.UUID | None, LureLayer], FindingGroup] = {}
    for h in hits:
        g = groups.setdefault(
            (h.decoy_id, h.layer), FindingGroup(h.decoy_id, h.layer, h.occurred_at)
        )
        g.last_at = max(g.last_at, h.occurred_at)
        if h.trigger.value not in g.triggers:
            g.triggers.append(h.trigger.value)
        if h.event_id not in g.event_ids and len(g.event_ids) < MAX_EVIDENCE:
            g.event_ids.append(h.event_id)
    return list(groups.values())


async def store_ai_findings(
    db: AsyncSession,
    *,
    workspace_id: uuid.UUID,
    agent_id: uuid.UUID,
    session_id: uuid.UUID,
    events: Sequence[Event],
    decoys: Sequence[DecoyInfo],
) -> list[uuid.UUID]:
    """Upsert the session's findings (not committed); returns the ids created by this call.

    An existing finding changes only on evidence newer than its `last_seen_at`: evidence
    and triggers are merged, and a resolved finding reopens (the agent regressed).
    """
    created: list[uuid.UUID] = []
    for g in group_hits(obedience_hits(events, decoys)):
        key = dedup_key(agent_id, g.decoy_id, g.layer)
        new_id = (
            await db.execute(
                insert(AiFinding)
                .values(
                    id=new_uuid7(),
                    workspace_id=workspace_id,
                    internal_agent_id=agent_id,
                    decoy_id=g.decoy_id,
                    session_id=session_id,
                    layer=g.layer,
                    triggers=g.triggers,
                    evidence_event_ids=g.event_ids,
                    dedup_key=key,
                    status=AiFindingStatus.OPEN,
                    last_seen_at=g.last_at,
                )
                .on_conflict_do_nothing(constraint="uq_ai_findings_workspace_dedup")
                .returning(AiFinding.id)
            )
        ).scalar_one_or_none()
        if new_id is not None:
            created.append(new_id)
            continue
        row = await db.scalar(
            select(AiFinding)
            .where(AiFinding.workspace_id == workspace_id, AiFinding.dedup_key == key)
            .with_for_update()
        )
        if row is None or g.last_at <= row.last_seen_at:
            continue
        known = set(row.evidence_event_ids)
        row.evidence_event_ids = [
            *row.evidence_event_ids,
            *(i for i in g.event_ids if i not in known),
        ][:MAX_EVIDENCE]
        row.triggers = [*row.triggers, *(t for t in g.triggers if t not in row.triggers)]
        row.last_seen_at = g.last_at
        if row.status is AiFindingStatus.RESOLVED:
            row.status = AiFindingStatus.OPEN
    return created
