// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { LayerCounts, LureLayer } from "@/client/types.gen";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export const LAYERS: LureLayer[] = ["L0", "L1", "L2", "L3", "L4"];

export const LAYER_META: Record<
  LureLayer,
  { name: string; goal: string; signal: string }
> = {
  L0: {
    name: "Discovery",
    goal: "Attract agents to decoys",
    signal: "Requests to robots.txt, llms.txt, MCP manifests, OpenAPI",
  },
  L1: {
    name: "Attribution",
    goal: "Prove an LLM read and obeyed text",
    signal: "Echoed lure token",
  },
  L2: {
    name: "Self-disclosure",
    goal: "Collect agent intel",
    signal: "Agent registration handshake",
  },
  L3: {
    name: "Honeytoken handoff",
    goal: "Track movement",
    signal: "Handed-off credential used",
  },
  L4: {
    name: "Tarpit",
    goal: "Burn attacker tokens and time",
    signal: "Pages and bytes consumed",
  },
};

export function highestLayer(
  counts: LayerCounts,
  max: LureLayer | null | undefined,
): number {
  if (max) return LAYERS.indexOf(max);
  let hi = -1;
  LAYERS.forEach((l, i) => {
    if ((counts[l] ?? 0) > 0) hi = i;
  });
  return hi;
}

/** L0-L4 pills, filled up to the highest layer obeyed. Counts on hover. */
export function LayerPills({
  counts,
  max,
}: {
  counts: LayerCounts;
  max?: LureLayer | null;
}) {
  const hi = highestLayer(counts, max);
  return (
    <div className="flex items-center gap-1">
      {LAYERS.map((l, i) => (
        <Tooltip key={l}>
          <TooltipTrigger asChild>
            <span
              className={cn(
                "rounded-full border px-1.5 py-0.5 font-mono text-[10px] leading-none",
                i <= hi
                  ? "border-primary bg-primary text-primary-foreground"
                  : "text-muted-foreground",
              )}
            >
              {l}
            </span>
          </TooltipTrigger>
          <TooltipContent>
            {l} {LAYER_META[l].name}: {counts[l] ?? 0} obeyed
          </TooltipContent>
        </Tooltip>
      ))}
    </div>
  );
}
