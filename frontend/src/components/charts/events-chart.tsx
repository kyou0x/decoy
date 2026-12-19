// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import type { ClassificationTimeseriesPoint } from "@/client/types.gen";
import {
  type ChartConfig,
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";

const config = {
  human: { label: "Human", color: "var(--cls-human)" },
  script: { label: "Script", color: "var(--cls-script)" },
  ai_agent: { label: "AI agent", color: "var(--cls-agent)" },
  unknown: { label: "Unknown", color: "var(--cls-unknown)" },
} satisfies ChartConfig;

const KEYS = ["unknown", "human", "script", "ai_agent"] as const;

export function EventsChart({
  data,
}: {
  data: ClassificationTimeseriesPoint[];
}) {
  const rows = data.map((p) => ({
    ...p,
    bucket: new Date(p.bucket).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    }),
  }));
  return (
    <ChartContainer config={config} className="h-56 w-full">
      <AreaChart data={rows} margin={{ left: 0, right: 8, top: 8 }}>
        <CartesianGrid vertical={false} />
        <XAxis
          dataKey="bucket"
          tickLine={false}
          axisLine={false}
          minTickGap={32}
        />
        <YAxis
          tickLine={false}
          axisLine={false}
          width={32}
          allowDecimals={false}
        />
        <ChartTooltip content={<ChartTooltipContent />} />
        <ChartLegend content={<ChartLegendContent />} />
        {KEYS.map((k) => (
          <Area
            key={k}
            dataKey={k}
            type="monotone"
            stackId="a"
            stroke={`var(--color-${k})`}
            fill={`var(--color-${k})`}
            fillOpacity={0.4}
          />
        ))}
      </AreaChart>
    </ChartContainer>
  );
}
