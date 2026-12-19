// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  Background,
  type Edge,
  Handle,
  MarkerType,
  type Node,
  type NodeProps,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  GlobeIcon,
  KeyRoundIcon,
  MousePointerClickIcon,
  PauseIcon,
  PlayIcon,
  ServerIcon,
  ShieldAlertIcon,
  SkipBackIcon,
  SwordsIcon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import type { GraphNodeKind, GraphPayload } from "@/client/types.gen";
import { Button } from "@/components/ui/button";

const KIND_ICON: Record<GraphNodeKind, typeof GlobeIcon> = {
  actor: MousePointerClickIcon,
  src_ip: GlobeIcon,
  decoy: ShieldAlertIcon,
  credential: KeyRoundIcon,
  technique: SwordsIcon,
  asset: ServerIcon,
};

function riskColor(r: number): string {
  if (r >= 0.8) return "var(--sev-critical)";
  if (r >= 0.6) return "var(--sev-high)";
  if (r >= 0.35) return "var(--sev-medium)";
  return "var(--sev-low)";
}

type BadgeData = {
  label: string;
  kind: GraphNodeKind;
  risk: number;
  size: number;
  center: boolean;
};

function RingNode({ data }: NodeProps<Node<BadgeData>>) {
  const Icon = KIND_ICON[data.kind];
  const s = data.size;
  const stroke = 3;
  const r = (s - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const color = riskColor(data.risk);
  const hidden = {
    opacity: 0,
    top: "50%",
    left: "50%",
    pointerEvents: "none",
  } as const;
  return (
    <div className="relative" style={{ width: s, height: s }}>
      <svg
        width={s}
        height={s}
        className="absolute inset-0 -rotate-90"
        aria-hidden="true"
      >
        <circle
          cx={s / 2}
          cy={s / 2}
          r={r}
          fill="#10131a"
          stroke="#232938"
          strokeWidth={stroke}
        />
        <circle
          cx={s / 2}
          cy={s / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={`${circ * data.risk} ${circ}`}
          style={{ filter: `drop-shadow(0 0 4px ${color})` }}
        />
      </svg>
      <div className="absolute inset-0 flex items-center justify-center text-foreground/90">
        <Icon style={{ width: s * 0.38, height: s * 0.38 }} />
      </div>
      <span
        className="absolute left-1/2 -translate-x-1/2 whitespace-nowrap text-[10px] text-muted-foreground"
        style={{ top: s + 4 }}
      >
        {data.label}
      </span>
      <Handle type="target" position={Position.Top} style={hidden} />
      <Handle type="source" position={Position.Top} style={hidden} />
    </div>
  );
}

const nodeTypes = { ring: RingNode };

type Laid = { nodes: Node<BadgeData>[]; order: string[] };

// Radial layout: BFS rings around the most connected actor/host.
function layout(
  graph: GraphPayload,
  risk: Record<string, number> | undefined,
): Laid {
  const deg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of graph.nodes) {
    deg.set(n.id, 0);
    adj.set(n.id, []);
  }
  for (const e of graph.edges) {
    adj.get(e.source)?.push(e.target);
    adj.get(e.target)?.push(e.source);
    deg.set(e.source, (deg.get(e.source) ?? 0) + (e.weight ?? 1));
    deg.set(e.target, (deg.get(e.target) ?? 0) + (e.weight ?? 1));
  }
  const root =
    graph.nodes.find((n) => n.kind === "actor")?.id ??
    [...deg.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  const depth = new Map<string, number>();
  const order: string[] = [];
  if (root) {
    depth.set(root, 0);
    const queue = [root];
    while (queue.length) {
      const id = queue.shift() as string;
      order.push(id);
      for (const nb of adj.get(id) ?? []) {
        if (!depth.has(nb)) {
          depth.set(nb, (depth.get(id) ?? 0) + 1);
          queue.push(nb);
        }
      }
    }
  }
  for (const n of graph.nodes) {
    if (!depth.has(n.id)) {
      depth.set(n.id, 1);
      order.push(n.id);
    }
  }
  const maxDeg = Math.max(1, ...deg.values());
  const rings = new Map<number, string[]>();
  for (const id of order) {
    const d = depth.get(id) ?? 0;
    rings.set(d, [...(rings.get(d) ?? []), id]);
  }
  const pos = new Map<string, { x: number; y: number }>();
  for (const [d, ids] of rings) {
    const radius = d * 190;
    ids.forEach((id, i) => {
      const a =
        d === 0 ? 0 : (i / ids.length) * Math.PI * 2 + d * 0.6 - Math.PI / 2;
      pos.set(id, { x: Math.cos(a) * radius, y: Math.sin(a) * radius });
    });
  }
  const nodes = graph.nodes.map((n): Node<BadgeData> => {
    const center = n.id === root;
    const size = center ? 76 : 46;
    const p = pos.get(n.id) ?? { x: 0, y: 0 };
    const rk =
      risk?.[n.id] ?? Math.min(1, 0.2 + ((deg.get(n.id) ?? 0) / maxDeg) * 0.7);
    return {
      id: n.id,
      type: "ring",
      position: { x: p.x - size / 2, y: p.y - size / 2 },
      data: { label: n.label, kind: n.kind, risk: rk, size, center },
      draggable: true,
    };
  });
  return { nodes, order };
}

function GraphInner({
  graph,
  risk,
  edgeLabels,
}: {
  graph: GraphPayload;
  risk?: Record<string, number>;
  edgeLabels?: Record<string, string>;
}) {
  const laid = useMemo(() => layout(graph, risk), [graph, risk]);
  const total = laid.order.length;
  const [step, setStep] = useState(total);
  const [playing, setPlaying] = useState(false);
  const rf = useReactFlow();

  useEffect(() => setStep(total), [total]);
  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => {
      setStep((s) => {
        if (s >= total) {
          setPlaying(false);
          return total;
        }
        return s + 1;
      });
    }, 700);
    return () => clearInterval(t);
  }, [playing, total]);
  useEffect(() => {
    const id = requestAnimationFrame(() => rf.fitView({ padding: 0.25 }));
    return () => cancelAnimationFrame(id);
  }, [rf, laid]);

  const visible = useMemo(
    () => new Set(laid.order.slice(0, step)),
    [laid, step],
  );
  const nodes = laid.nodes.map((n) => ({ ...n, hidden: !visible.has(n.id) }));
  const edges: Edge[] = graph.edges.map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    type: "straight",
    hidden: !(visible.has(e.source) && visible.has(e.target)),
    label: edgeLabels?.[e.id] ?? e.kind.replace(/_/g, " "),
    labelStyle: { fontSize: 9, fill: "#9aa3b5" },
    labelBgStyle: { fill: "#0b0d12", fillOpacity: 0.85 },
    labelBgPadding: [4, 2],
    markerEnd: {
      type: MarkerType.ArrowClosed,
      color: "#4b5468",
      width: 12,
      height: 12,
    },
    style: { stroke: "#4b5468", strokeWidth: 1 },
  }));

  return (
    <div className="relative size-full">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        minZoom={0.2}
        nodesConnectable={false}
        proOptions={{ hideAttribution: true }}
        style={{ background: "#07090d" }}
      >
        <Background gap={28} color="#161a24" />
      </ReactFlow>
      <div className="absolute inset-x-3 bottom-3 flex items-center gap-2 rounded-md border bg-card/90 px-2 py-1.5 backdrop-blur">
        <Button
          size="icon"
          variant="ghost"
          className="size-6"
          onClick={() => {
            setPlaying(false);
            setStep(1);
          }}
          aria-label="Restart"
        >
          <SkipBackIcon className="size-3" />
        </Button>
        <Button
          size="icon"
          variant="ghost"
          className="size-6"
          onClick={() => {
            if (step >= total) setStep(1);
            setPlaying((p) => !p);
          }}
          aria-label={playing ? "Pause" : "Play"}
        >
          {playing ? (
            <PauseIcon className="size-3" />
          ) : (
            <PlayIcon className="size-3" />
          )}
        </Button>
        <input
          type="range"
          min={1}
          max={Math.max(1, total)}
          value={step}
          onChange={(e) => {
            setPlaying(false);
            setStep(Number(e.target.value));
          }}
          className="h-1 flex-1 accent-[var(--primary)]"
          aria-label="Graph time"
        />
        <span className="w-10 text-right font-mono text-[10px] text-muted-foreground">
          {step}/{total}
        </span>
      </div>
    </div>
  );
}

export function RadialGraph(props: {
  graph: GraphPayload;
  risk?: Record<string, number>;
  edgeLabels?: Record<string, string>;
}) {
  return (
    <ReactFlowProvider>
      <GraphInner {...props} />
    </ReactFlowProvider>
  );
}
