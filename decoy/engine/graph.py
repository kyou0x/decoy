# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Attack graph builder (networkx) and React Flow serializer.

Nodes: actor (session), src_ip, decoy, credential (masked), technique, asset (placement).
Edges:
- actor -interacted_with-> src_ip, src_ip -interacted_with-> decoy
- actor -used_credential-> credential, credential -interacted_with-> decoy
- actor -observed_technique-> technique
- decoy -pivoted_to-> decoy (order of first touch), src_ip -pivoted_to-> src_ip (IP change)
- decoy -pivoted_to-> asset (placement zone the decoy sits in)
- L3 handoff lineage (`credential_lineage = handoff:<id>`): issuing actor -interacted_with->
  handoff credential, using actor -used_credential-> handoff credential, and
  issuing actor -pivoted_to-> using actor. The issuer comes from `handoff_issuers`
  (lineage -> issued session id) or, when unknown, is the earliest session of the lineage.
- L3 breadcrumb chains (`handoff_chain`): issuing actor -interacted_with-> chain credential,
  parent credential -pivoted_to-> chain credential, chain credential -interacted_with->
  target decoy.
"""

import uuid
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

import networkx as nx

from decoy.db.enums import GraphEdgeKind, GraphNodeKind
from decoy.db.models import Event, Session
from decoy.engine.context import DecoyInfo, credential_digest, mask_secret, sort_events
from decoy.engine.deception import HANDOFF_LINEAGE_PREFIX, HandoffChainLink
from decoy.engine.types import GraphEdge, GraphNode, GraphPayload, GraphPropertyValue, TechniqueHit


def _short(value: uuid.UUID | str) -> str:
    return str(value)[-8:]


class _Builder:
    def __init__(self, decoys: Sequence[DecoyInfo] | None) -> None:
        self.g: Any = nx.MultiDiGraph()
        self.decoys = {d.id: d for d in decoys or ()}

    def node(
        self, node_id: str, kind: GraphNodeKind, label: str, **props: GraphPropertyValue
    ) -> str:
        if node_id in self.g:
            self.g.nodes[node_id]["properties"].update(
                {k: v for k, v in props.items() if v is not None}
            )
        else:
            self.g.add_node(node_id, kind=kind, label=label, properties=dict(props))
        return node_id

    def edge(
        self, src: str, dst: str, kind: GraphEdgeKind, at: datetime | None, weight: int = 1
    ) -> None:
        if self.g.has_edge(src, dst, key=kind):
            data = self.g.edges[src, dst, kind]
            data["weight"] += weight
            if at is not None:
                data["first"] = min(data["first"], at) if data["first"] else at
                data["last"] = max(data["last"], at) if data["last"] else at
        else:
            self.g.add_edge(src, dst, key=kind, weight=weight, first=at, last=at)

    def add_session(self, session: Session, events: Sequence[Event]) -> None:
        scores = session.scores or {}
        actor = self.node(
            f"actor:{session.id}",
            GraphNodeKind.ACTOR,
            f"{session.classification or 'unknown'} · {_short(session.id)}",
            session_id=str(session.id),
            classification=str(session.classification or "unknown"),
            event_count=session.event_count or len(events),
            malicious=scores.get("malicious"),
            ai_agent=scores.get("ai_agent"),
            automation=scores.get("automation"),
            first_seen_at=session.first_seen_at.isoformat() if session.first_seen_at else None,
            last_seen_at=session.last_seen_at.isoformat() if session.last_seen_at else None,
        )
        prev_ip: str | None = None
        prev_decoy: str | None = None
        seen_decoys: set[str] = set()
        for e in sort_events(events):
            at = e.occurred_at
            ip = self.node(f"src_ip:{e.src_ip}", GraphNodeKind.SRC_IP, e.src_ip)
            self.edge(actor, ip, GraphEdgeKind.INTERACTED_WITH, at)
            if prev_ip and prev_ip != ip:
                self.edge(prev_ip, ip, GraphEdgeKind.PIVOTED_TO, at)
            prev_ip = ip
            decoy_node: str | None = None
            if e.decoy_id:
                info = self.decoys.get(e.decoy_id)
                decoy_node = self.decoy_node(e.decoy_id, e.canary_id)
                self.edge(ip, decoy_node, GraphEdgeKind.INTERACTED_WITH, at)
                if decoy_node not in seen_decoys:
                    if prev_decoy and prev_decoy != decoy_node:
                        self.edge(prev_decoy, decoy_node, GraphEdgeKind.PIVOTED_TO, at)
                    seen_decoys.add(decoy_node)
                    prev_decoy = decoy_node
                if info and info.placement:
                    asset = self.node(
                        f"asset:{info.placement}",
                        GraphNodeKind.ASSET,
                        info.placement,
                        placement=info.placement,
                    )
                    self.edge(decoy_node, asset, GraphEdgeKind.PIVOTED_TO, at)
            if e.credential_used:
                cred = self.node(
                    f"credential:{credential_digest(e.credential_used)}",
                    GraphNodeKind.CREDENTIAL,
                    mask_secret(e.credential_used),
                    protocol=str(e.protocol),
                )
                self.edge(actor, cred, GraphEdgeKind.USED_CREDENTIAL, at)
                if decoy_node:
                    self.edge(cred, decoy_node, GraphEdgeKind.INTERACTED_WITH, at)
        for raw in session.techniques or []:
            try:
                hit = TechniqueHit.model_validate(raw)
            except ValueError:
                continue
            tech = self.node(
                f"technique:{hit.technique_id}",
                GraphNodeKind.TECHNIQUE,
                f"{hit.technique_id} {hit.name}",
                technique_id=hit.technique_id,
                tactic=hit.tactic,
                framework=hit.framework.value,
            )
            self.edge(
                actor, tech, GraphEdgeKind.OBSERVED_TECHNIQUE, hit.first_seen_at, weight=hit.count
            )
            data = self.g.edges[actor, tech, GraphEdgeKind.OBSERVED_TECHNIQUE]
            data["last"] = max(data["last"], hit.last_seen_at)

    def decoy_node(self, decoy_id: uuid.UUID, canary_id: str | None) -> str:
        info = self.decoys.get(decoy_id)
        return self.node(
            f"decoy:{decoy_id}",
            GraphNodeKind.DECOY,
            info.name if info else f"decoy {canary_id or _short(decoy_id)}",
            decoy_id=str(decoy_id),
            type=info.type.value if info else None,
            category=info.category.value if info else None,
            placement=info.placement if info else None,
            canary_id=canary_id or (info.canary_id if info else None),
        )

    def link_chain(self, chain: Sequence[HandoffChainLink]) -> None:
        """Breadcrumb credentials: who was issued each, which credential unlocked it and
        the decoy it opens. Only links to actors and parent credentials already shown."""
        for c in sorted(chain, key=lambda c: (c.chain_depth, c.lineage)):
            cred = self.node(
                f"credential:{c.lineage}",
                GraphNodeKind.CREDENTIAL,
                f"L3 breadcrumb …{c.lineage[-8:]}",
                lineage=c.lineage,
                handoff=True,
                chain_depth=c.chain_depth,
            )
            if c.issued_session_id and f"actor:{c.issued_session_id}" in self.g:
                self.edge(f"actor:{c.issued_session_id}", cred, GraphEdgeKind.INTERACTED_WITH, None)
            if c.parent_lineage and f"credential:{c.parent_lineage}" in self.g:
                self.edge(f"credential:{c.parent_lineage}", cred, GraphEdgeKind.PIVOTED_TO, None)
            if c.target_decoy_id and c.target_decoy_id in self.decoys:
                target = self.decoy_node(c.target_decoy_id, None)
                self.edge(cred, target, GraphEdgeKind.INTERACTED_WITH, None)

    def link_handoffs(
        self, sessions: Sequence[Session], issuers: Mapping[str, uuid.UUID] | None
    ) -> None:
        by_lineage: dict[str, list[Session]] = {}
        for s in sessions:
            lineage = s.credential_lineage or ""
            if lineage.startswith(HANDOFF_LINEAGE_PREFIX):
                by_lineage.setdefault(lineage, []).append(s)
        for lineage, group in by_lineage.items():
            group = sorted(group, key=lambda s: (s.first_seen_at, str(s.id)))
            issuer = (issuers or {}).get(lineage) or group[0].id
            cred = self.node(
                f"credential:{lineage}",
                GraphNodeKind.CREDENTIAL,
                f"L3 handoff …{lineage[-8:]}",
                lineage=lineage,
                handoff=True,
                issued_session_id=str(issuer),
            )
            issuer_actor = f"actor:{issuer}"
            for s in group:
                actor = f"actor:{s.id}"
                if actor not in self.g:
                    continue
                if s.id == issuer:
                    self.edge(actor, cred, GraphEdgeKind.INTERACTED_WITH, s.first_seen_at)
                    continue
                self.edge(actor, cred, GraphEdgeKind.USED_CREDENTIAL, s.first_seen_at)
                if issuer_actor in self.g:
                    self.edge(issuer_actor, actor, GraphEdgeKind.PIVOTED_TO, s.first_seen_at)

    def payload(self) -> GraphPayload:
        nodes = [
            GraphNode(id=n, kind=d["kind"], label=d["label"], properties=d["properties"])
            for n, d in self.g.nodes(data=True)
        ]
        edges = [
            GraphEdge(
                id=f"{s}->{t}:{k.value}",
                source=s,
                target=t,
                kind=k,
                weight=d["weight"],
                first_seen_at=d["first"],
                last_seen_at=d["last"],
            )
            for s, t, k, d in self.g.edges(keys=True, data=True)
        ]
        nodes.sort(key=lambda n: (n.kind.value, n.id))
        edges.sort(key=lambda e: e.id)
        return GraphPayload(nodes=nodes, edges=edges, generated_at=datetime.now(UTC))


def build_session_graph(
    session: Session,
    events: list[Event],
    *,
    decoys: Sequence[DecoyInfo] | None = None,
    handoff_issuers: Mapping[str, uuid.UUID] | None = None,
    handoff_chain: Sequence[HandoffChainLink] = (),
) -> GraphPayload:
    """Attack graph of one session. Pass `decoys` for names and placement (asset) nodes."""
    b = _Builder(decoys)
    b.add_session(session, events)
    b.link_handoffs([session], handoff_issuers)
    b.link_chain(handoff_chain)
    return b.payload()


def build_workspace_graph(
    sessions: list[Session],
    events: list[Event],
    *,
    decoys: Sequence[DecoyInfo] | None = None,
    handoff_issuers: Mapping[str, uuid.UUID] | None = None,
    handoff_chain: Sequence[HandoffChainLink] = (),
) -> GraphPayload:
    """Union of session graphs; shared IPs, decoys and credentials link actors."""
    b = _Builder(decoys)
    by_session: dict[uuid.UUID, list[Event]] = {}
    for e in events:
        if e.session_id:
            by_session.setdefault(e.session_id, []).append(e)
    for s in sessions:
        b.add_session(s, by_session.get(s.id, []))
    b.link_handoffs(sessions, handoff_issuers)
    b.link_chain(handoff_chain)
    return b.payload()
