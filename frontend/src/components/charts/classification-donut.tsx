// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { Cell, Pie, PieChart } from "recharts";
import type { ClassificationCount } from "@/client/types.gen";
import { CLASSIFICATION_META } from "@/components/sessions/classification-badge";
import {
  type ChartConfig,
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";

const config = {
  count: { label: "Sessions" },
} satisfies ChartConfig;

export function ClassificationDonut({ data }: { data: ClassificationCount[] }) {
  const total = data.reduce((n, d) => n + d.count, 0);
  const rows = data.map((d) => ({
    name: CLASSIFICATION_META[d.classification].label,
    count: d.count,
    fill: CLASSIFICATION_META[d.classification].color,
  }));
  return (
    <div className="flex items-center gap-6">
      <ChartContainer config={config} className="size-40 shrink-0">
        <PieChart>
          <ChartTooltip content={<ChartTooltipContent hideLabel />} />
          <Pie
            data={
              total === 0
                ? [{ name: "None", count: 1, fill: "var(--muted)" }]
                : rows
            }
            dataKey="count"
            nameKey="name"
            innerRadius={48}
            outerRadius={72}
            strokeWidth={2}
          >
            {(total === 0 ? [{ fill: "var(--muted)" }] : rows).map((r, i) => (
              <Cell key={i} fill={r.fill} />
            ))}
          </Pie>
        </PieChart>
      </ChartContainer>
      <ul className="space-y-1.5 text-sm">
        {rows.map((r) => (
          <li key={r.name} className="flex items-center gap-2">
            <span
              className="size-2 rounded-full"
              style={{ backgroundColor: r.fill }}
            />
            <span className="text-muted-foreground">{r.name}</span>
            <span className="ml-auto pl-4 font-mono text-xs">{r.count}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
