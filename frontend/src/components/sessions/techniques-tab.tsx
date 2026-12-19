// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { SwordsIcon } from "lucide-react";
import type { TechniqueHit } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { RelativeTime } from "@/components/common/relative-time";
import { Badge } from "@/components/ui/badge";

export function TechniquesTab({ techniques }: { techniques: TechniqueHit[] }) {
  if (techniques.length === 0) {
    return (
      <EmptyState
        icon={SwordsIcon}
        title="No techniques mapped"
        description="Techniques are mapped from actions, features and rules as events arrive."
      />
    );
  }
  return (
    <div className="rounded-md border">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b text-left text-xs text-muted-foreground">
            <th className="px-3 py-2 font-normal">Technique</th>
            <th className="px-3 py-2 font-normal">Tactic</th>
            <th className="px-3 py-2 font-normal">Framework</th>
            <th className="px-3 py-2 font-normal">Source</th>
            <th className="px-3 py-2 font-normal">Count</th>
            <th className="px-3 py-2 font-normal">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {techniques.map((t) => (
            <tr
              key={`${t.technique_id}-${t.source}`}
              className="border-b last:border-0"
            >
              <td className="px-3 py-2">
                <span className="font-mono text-xs">{t.technique_id}</span>{" "}
                <span>{t.name}</span>
              </td>
              <td className="px-3 py-2 text-muted-foreground">
                {t.tactic ?? "n/a"}
              </td>
              <td className="px-3 py-2">
                <Badge variant="outline">
                  {t.framework === "atlas" ? "ATLAS" : "ATT&CK"}
                </Badge>
              </td>
              <td className="px-3 py-2 text-muted-foreground">{t.source}</td>
              <td className="px-3 py-2 font-mono text-xs">{t.count}</td>
              <td className="px-3 py-2 text-xs">
                <RelativeTime value={t.last_seen_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
