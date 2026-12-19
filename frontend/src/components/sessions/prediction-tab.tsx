// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { TrendingUpIcon } from "lucide-react";
import type { Prediction } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";

export function PredictionTab({
  prediction,
}: {
  prediction: Prediction | null;
}) {
  if (!prediction) {
    return (
      <EmptyState
        icon={TrendingUpIcon}
        title="No prediction yet"
        description="A prediction is generated once the session has enough activity."
      />
    );
  }
  return (
    <div className="space-y-8">
      <p className="rounded-md border border-dashed px-3 py-2 text-sm text-muted-foreground">
        These are estimates from a first-order transition model (
        {prediction.model_version}), not certainties. Treat them as
        prioritization hints.
      </p>
      <section className="space-y-3">
        <h3 className="text-sm font-medium">
          Likely next techniques (estimated)
        </h3>
        <ul className="divide-y rounded-md border">
          {prediction.next_techniques.slice(0, 5).map((t) => (
            <li key={t.technique_id} className="space-y-1.5 px-3 py-2.5">
              <div className="flex items-center gap-3 text-sm">
                <span className="font-mono text-xs text-muted-foreground">
                  {t.technique_id}
                </span>
                <span className="flex-1">{t.name}</span>
                <span className="font-mono text-xs">
                  {Math.round(t.probability * 100)}%
                </span>
              </div>
              <div className="h-1.5 rounded-full bg-muted">
                <div
                  className="h-full rounded-full bg-primary"
                  style={{ width: `${Math.round(t.probability * 100)}%` }}
                />
              </div>
              <p className="text-xs text-muted-foreground">{t.rationale}</p>
            </li>
          ))}
        </ul>
      </section>
      {prediction.assets_at_risk && prediction.assets_at_risk.length > 0 ? (
        <section className="space-y-3">
          <h3 className="text-sm font-medium">Assets at risk (estimated)</h3>
          <ul className="divide-y rounded-md border">
            {prediction.assets_at_risk.map((a) => (
              <li
                key={`${a.asset}-${a.decoy_id}`}
                className="space-y-0.5 px-3 py-2.5"
              >
                <div className="flex items-center justify-between text-sm">
                  <span>{a.asset}</span>
                  <span className="font-mono text-xs">
                    {Math.round(a.risk * 100)}%
                  </span>
                </div>
                <p className="text-xs text-muted-foreground">{a.rationale}</p>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      {prediction.recommended_controls &&
      prediction.recommended_controls.length > 0 ? (
        <section className="space-y-3">
          <h3 className="text-sm font-medium">Recommended controls</h3>
          <ul className="divide-y rounded-md border">
            {prediction.recommended_controls.map((c) => (
              <li key={c.key} className="space-y-0.5 px-3 py-2.5">
                <p className="text-sm font-medium">{c.title}</p>
                <p className="text-sm text-muted-foreground">{c.description}</p>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}
