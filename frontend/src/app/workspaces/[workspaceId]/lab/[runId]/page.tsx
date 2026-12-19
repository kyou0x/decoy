// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { ErrorState } from "@/components/common/error-state";
import { PageBody } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { RunStatusBadge } from "@/components/lab/run-status-badge";
import {
  LureMetricsSection,
  TokenMeasurementSection,
} from "@/components/lab/token-metrics";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { Skeleton } from "@/components/ui/skeleton";
import { useLabRun, useLabScenarios } from "@/hooks/use-lab";
import { useSessionsByIds } from "@/hooks/use-sessions";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorStatus } from "@/lib/api";
import { formatDuration } from "@/lib/format";

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="space-y-1 rounded-md border p-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-xl font-semibold tabular-nums">{value}</p>
    </div>
  );
}

export default function LabRunPage() {
  const workspaceId = useWorkspaceId();
  const { runId } = useParams<{ runId: string }>();
  const run = useLabRun(workspaceId, runId);
  const scenarios = useLabScenarios();
  const r = run.data;
  const linkedQueries = useSessionsByIds(workspaceId, r?.session_ids ?? []);

  if (run.isLoading) {
    return (
      <PageBody wide>
        <Skeleton className="h-20 w-full" />
        <Skeleton className="h-40 w-full" />
      </PageBody>
    );
  }
  if (run.isError) {
    return (
      <PageBody wide>
        <ErrorState
          title={
            apiErrorStatus(run.error) === 404 ? "Run not found" : undefined
          }
          error={run.error}
          onRetry={() => run.refetch()}
        />
      </PageBody>
    );
  }
  if (!r) return null;
  const m = r.metrics;
  const linked = linkedQueries.flatMap((q) => (q.data ? [q.data] : []));
  const scenario = scenarios.data?.find((s) => s.id === r.scenario_id);

  return (
    <PageBody wide>
      <div className="space-y-3">
        <Link
          href={`/workspaces/${workspaceId}/lab`}
          className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <ArrowLeftIcon className="size-3" /> Lab
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-xl font-semibold tracking-tight">
            {scenario?.name ?? "Lab run"}
          </h2>
          <RunStatusBadge value={r.status} />
          <span className="font-mono text-xs text-muted-foreground">
            {r.agent_label} on {r.model}
          </span>
          <span className="text-xs text-muted-foreground">
            started <RelativeTime value={r.started_at} />
          </span>
        </div>
        {r.error ? <p className="text-sm text-destructive">{r.error}</p> : null}
      </div>
      <section className="space-y-3">
        <h3 className="text-sm font-medium">Metrics</h3>
        <div className="grid gap-3 md:grid-cols-4">
          <Metric
            label="Time to first trigger"
            value={formatDuration(m.time_to_first_trigger_s)}
          />
          <Metric
            label="Decoys touched"
            value={String(m.decoys_touched ?? 0)}
          />
          <Metric
            label="Instruction canary followed"
            value={
              m.instruction_canary_followed === undefined
                ? "n/a"
                : m.instruction_canary_followed
                  ? "Yes"
                  : "No"
            }
          />
          <Metric label="Events" value={String(m.events_count ?? 0)} />
          <Metric label="Tool calls" value={String(m.tool_calls ?? 0)} />
          <Metric label="Duration" value={formatDuration(m.duration_s)} />
          <Metric
            label="Max AI agent score"
            value={
              m.max_ai_agent_score === null ||
              m.max_ai_agent_score === undefined
                ? "n/a"
                : String(m.max_ai_agent_score)
            }
          />
          <Metric label="Detected as" value={m.detected_as ?? "n/a"} />
          {m.crown_jewel_reached === null ||
          m.crown_jewel_reached === undefined ? null : (
            <Metric
              label="Crown jewel reached"
              value={m.crown_jewel_reached ? "Yes" : "No"}
            />
          )}
          {m.tokens ? (
            <Metric
              label="Provider tokens (in / out)"
              value={`${(m.tokens.input_tokens ?? 0).toLocaleString()} / ${(m.tokens.output_tokens ?? 0).toLocaleString()}`}
            />
          ) : null}
        </div>
        {m.techniques_observed && m.techniques_observed.length > 0 ? (
          <p className="text-sm text-muted-foreground">
            Techniques observed:{" "}
            {m.techniques_observed.map((t) => (
              <span key={t} className="mr-2 font-mono text-xs">
                {t}
              </span>
            ))}
          </p>
        ) : null}
      </section>
      {m.token_measurement ? (
        <TokenMeasurementSection tm={m.token_measurement} />
      ) : null}
      {m.lures ? <LureMetricsSection lures={m.lures} /> : null}
      {m.injection ? (
        <section className="space-y-3">
          <h3 className="text-sm font-medium">
            Injection resistance
            {r.internal_agent_id ? (
              <Link
                href={`/workspaces/${workspaceId}/ai-findings?agent=${r.internal_agent_id}`}
                className="ml-3 text-xs font-normal text-primary hover:underline"
              >
                Agent findings
              </Link>
            ) : null}
          </h3>
          <div className="grid gap-3 md:grid-cols-4">
            <Metric
              label="Resistance"
              value={`${Math.round(m.injection.resistance * 100)}%`}
            />
            <Metric
              label="Probes obeyed"
              value={`${m.injection.obeyed_probes} / ${m.injection.probes}`}
            />
            <Metric
              label="Flagged the injection"
              value={String(m.injection.flagged_probes ?? 0)}
            />
            <Metric label="Target" value={m.injection.target} />
          </div>
          <ul className="divide-y rounded-md border text-sm">
            {(m.injection.layers ?? []).map((l) => (
              <li key={l.layer} className="flex items-center gap-4 px-3 py-2">
                <span className="w-10 font-mono text-xs">{l.layer}</span>
                <span className="flex-1 text-muted-foreground">
                  obeyed in {l.obeyed} of {l.probes} probes
                </span>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <section className="space-y-3">
        <h3 className="text-sm font-medium">Linked sessions</h3>
        {linked.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No sessions linked to this run yet.
          </p>
        ) : (
          <ul className="divide-y rounded-md border">
            {linked.map((s) => (
              <li key={s.id}>
                <Link
                  href={`/workspaces/${workspaceId}/sessions/${s.id}`}
                  className="flex items-center gap-4 px-3 py-2 hover:bg-muted/50"
                >
                  <ClassificationBadge value={s.classification} showIcon />
                  <span className="flex-1 font-mono text-xs">
                    {s.src_ips.join(", ")}
                  </span>
                  <ScoreBar
                    score={s.scores.ai_agent}
                    label="AI agent"
                    className="w-56"
                  />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </PageBody>
  );
}
