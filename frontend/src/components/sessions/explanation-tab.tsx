// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import type { ScoreName, SessionDetail } from "@/client/types.gen";
import { ScoreBar } from "@/components/scores/score-bar";
import { titleCase } from "@/lib/format";
import { cn } from "@/lib/utils";

const ORDER: ScoreName[] = [
  "ai_agent",
  "automation",
  "malicious",
  "credential_exposure",
  "lateral_movement",
];

export function ExplanationTab({
  session,
}: {
  session: Pick<SessionDetail, "score_explanations" | "scoring_version">;
}) {
  const items = ORDER.map((n) => session.score_explanations[n]).filter(
    (x): x is NonNullable<typeof x> => Boolean(x),
  );
  if (items.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        No score explanations yet.
      </p>
    );
  }
  return (
    <div className="space-y-8">
      <p className="text-sm text-muted-foreground">
        Every score is a weighted combination of weak signals. No single signal
        proves automation or AI use.
        {session.scoring_version
          ? ` Scoring version ${session.scoring_version}.`
          : ""}
      </p>
      {items.map((r) => {
        const max = Math.max(
          1,
          ...r.contributions.map((c) => Math.abs(c.contribution)),
        );
        return (
          <section key={r.name} className="space-y-3">
            <div className="flex items-center gap-4">
              <h3 className="w-44 text-sm font-medium">{titleCase(r.name)}</h3>
              <ScoreBar score={r.score} className="max-w-xs flex-1" />
            </div>
            <div className="rounded-md border">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="px-3 py-2 font-normal">Feature</th>
                    <th className="px-3 py-2 font-normal">Value</th>
                    <th className="px-3 py-2 font-normal">Weight</th>
                    <th className="w-48 px-3 py-2 font-normal">Contribution</th>
                    <th className="px-3 py-2 font-normal">Why</th>
                  </tr>
                </thead>
                <tbody>
                  {r.contributions.map((c, i) => (
                    <tr
                      key={`${c.feature}-${i}`}
                      className="border-b last:border-0"
                    >
                      <td className="px-3 py-2 font-mono text-xs">
                        {c.feature}
                      </td>
                      <td className="px-3 py-2 font-mono text-xs">{c.value}</td>
                      <td className="px-3 py-2 font-mono text-xs">
                        {c.weight}
                      </td>
                      <td className="px-3 py-2">
                        <div className="flex items-center gap-2">
                          <div className="h-1.5 flex-1 rounded-full bg-muted">
                            <div
                              className={cn(
                                "h-full rounded-full",
                                c.contribution >= 0
                                  ? "bg-primary"
                                  : "bg-muted-foreground/50",
                              )}
                              style={{
                                width: `${(Math.abs(c.contribution) / max) * 100}%`,
                              }}
                            />
                          </div>
                          <span className="w-8 text-right font-mono text-xs">
                            {c.contribution > 0 ? "+" : ""}
                            {c.contribution}
                          </span>
                        </div>
                      </td>
                      <td className="px-3 py-2 text-xs text-muted-foreground">
                        {c.explanation}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
    </div>
  );
}
