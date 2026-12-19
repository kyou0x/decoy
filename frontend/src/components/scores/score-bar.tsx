// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { cn } from "@/lib/utils";

export function scoreBand(score: number): string {
  if (score >= 85) return "bg-sev-critical";
  if (score >= 65) return "bg-sev-high";
  if (score >= 35) return "bg-sev-medium";
  return "bg-muted-foreground/50";
}

export function ScoreBar({
  score,
  label,
  className,
}: {
  score: number | undefined;
  label?: string;
  className?: string;
}) {
  const value = Math.max(0, Math.min(100, Math.round(score ?? 0)));
  return (
    <div className={cn("flex items-center gap-2", className)}>
      {label ? (
        <span className="w-24 shrink-0 text-xs text-muted-foreground">
          {label}
        </span>
      ) : null}
      <div className="h-1.5 min-w-12 flex-1 rounded-full bg-muted">
        <div
          className={cn("h-full rounded-full", scoreBand(value))}
          style={{ width: `${value}%` }}
        />
      </div>
      <span className="w-7 text-right font-mono text-xs tabular-nums">
        {value}
      </span>
    </div>
  );
}
