// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import dagre from "@dagrejs/dagre";
import {
  Background,
  Controls,
  type Edge,
  MarkerType,
  type Node,
  type NodeProps,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  CircleHelpIcon,
  GlobeIcon,
  KeyRoundIcon,
  MousePointerClickIcon,
  ServerIcon,
  ShieldAlertIcon,
  SwordsIcon,
} from "lucide-react";
import { useMemo } from "react";
import type { GraphNodeKind, GraphPayload } from "@/client/types.gen";

const KIND: Record<GraphNodeKind, { icon: typeof GlobeIcon; color: string }> = {
  actor: { icon: MousePointerClickIcon, color: "var(--cls-agent)" },
  src_ip: { icon: GlobeIcon, color: "var(--cls-human)" },
  decoy: { icon: ShieldAlertIcon, color: "var(--sev-medium)" },
  credential: { icon: KeyRoundIcon, color: "var(--sev-high)" },
  technique: { icon: SwordsIcon, color: "var(--sev-critical)" },
  asset: { icon: ServerIcon, color: "var(--cls-unknown)" },
};

type NodeData = { label: string; kind: GraphNodeKind };

function DecoyNode({ data }: NodeProps<Node<NodeData>>) {
  const meta = KIND[data.kind] ?? {
    icon: CircleHelpIcon,
    color: "var(--muted)",
  };
  const Icon = meta.icon;
  return (
    <div
      className="flex items-center gap-2 rounded-md border bg-card px-2.5 py-1.5 text-xs"
      style={{ borderLeft: `3px solid ${meta.color}` }}
    >
      <Icon className="size-3.5 shrink-0" style={{ color: meta.color }} />
      <span className="max-w-44 truncate">{data.label}</span>
    </div>
  );
}

const nodeTypes = { decoy: DecoyNode };
const W = 190;
const H = 36;

function layout(graph: GraphPayload): {
  nodes: Node<NodeData>[];
  edges: Edge[];
} {
  const g = new dagre.graphlib.Graph();
  g.setGraph({ rankdir: "LR", nodesep: 24, ranksep: 70 });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of graph.nodes) g.setNode(n.id, { width: W, height: H });
  for (const e of graph.edges) g.setEdge(e.source, e.target);
  dagre.layout(g);
  const nodes = graph.nodes.map((n): Node<NodeData> => {
    const p = g.node(n.id);
    return {
      id: n.id,
      type: "decoy",
      position: { x: p.x - W / 2, y: p.y - H / 2 },
      data: { label: n.label, kind: n.kind },
    };
  });
  const edges = graph.edges.map(
    (e): Edge => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label:
        (e.weight ?? 1) > 1
          ? `${e.kind.replace(/_/g, " ")} x${e.weight}`
          : e.kind.replace(/_/g, " "),
      labelStyle: { fontSize: 10, fill: "var(--muted-foreground)" },
      labelBgStyle: { fill: "var(--background)" },
      markerEnd: { type: MarkerType.ArrowClosed },
      style: { stroke: "var(--muted-foreground)", strokeWidth: 1 },
    }),
  );
  return { nodes, edges };
}

export function GraphCanvas({
  graph,
  height = "32rem",
}: {
  graph: GraphPayload;
  height?: string;
}) {
  const { nodes, edges } = useMemo(() => layout(graph), [graph]);
  return (
    <div className="w-full rounded-md border" style={{ height }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        minZoom={0.2}
        nodesConnectable={false}
        proOptions={{ hideAttribution: true }}
      >
        <Background gap={20} />
        <Controls showInteractive={false} />
      </ReactFlow>
    </div>
  );
}

export function GraphLegend() {
  return (
    <div className="flex flex-wrap gap-3 text-xs text-muted-foreground">
      {(Object.keys(KIND) as GraphNodeKind[]).map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span
            className="size-2 rounded-full"
            style={{ backgroundColor: KIND[k].color }}
          />
          {k.replace("_", " ")}
        </span>
      ))}
    </div>
  );
}
