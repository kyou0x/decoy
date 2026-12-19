// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import Link from "next/link";
import { useState } from "react";
import type { OverviewWindow } from "@/client/types.gen";
import { SeverityBadge } from "@/components/alerts/severity-badge";
import { ClassificationDonut } from "@/components/charts/classification-donut";
import { EventsChart } from "@/components/charts/events-chart";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { CardSkeleton } from "@/components/common/table-skeleton";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useOverview } from "@/hooks/use-overview";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { formatDuration } from "@/lib/format";

function Kpi({
  label,
  value,
  hint,
}: {
  label: string;
  value: string;
  hint?: string;
}) {
  return (
    <div className="space-y-1 rounded-md border p-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-2xl font-semibold tabular-nums">{value}</p>
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

function Section({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-3">
      <h3 className="text-sm font-medium">{title}</h3>
      {children}
    </section>
  );
}

export default function OverviewPage() {
  const workspaceId = useWorkspaceId();
  const [window, setWindow] = useState<OverviewWindow>("24h");
  const overview = useOverview(workspaceId, window);
  const { data, isLoading } = overview;
  const base = `/workspaces/${workspaceId}`;

  return (
    <PageBody wide>
      <PageHeader
        title="Overview"
        description="Live picture of what is touching your decoys."
        actions={
          <ToggleGroup
            type="single"
            variant="outline"
            size="sm"
            value={window}
            onValueChange={(v) => v && setWindow(v as OverviewWindow)}
          >
            <ToggleGroupItem value="24h">24h</ToggleGroupItem>
            <ToggleGroupItem value="7d">7d</ToggleGroupItem>
            <ToggleGroupItem value="30d">30d</ToggleGroupItem>
          </ToggleGroup>
        }
      />
      {overview.isError ? (
        <ErrorState error={overview.error} onRetry={() => overview.refetch()} />
      ) : null}
      {overview.isError ? null : isLoading || !data ? (
        <div className="grid gap-4 md:grid-cols-3">
          {[0, 1, 2, 3, 4, 5].map((i) => (
            <CardSkeleton key={i} />
          ))}
        </div>
      ) : (
        <>
          <div className="grid gap-4 md:grid-cols-3">
            <Kpi
              label="Active sessions"
              value={String(data.kpis.active_sessions)}
            />
            <Kpi
              label="AI agent sessions"
              value={String(data.kpis.ai_agent_sessions)}
            />
            <Kpi label="Open alerts" value={String(data.kpis.open_alerts)} />
            <Kpi
              label="Median time to first trigger"
              value={formatDuration(data.kpis.median_time_to_first_trigger_s)}
              hint={`${data.kpis.active_decoys} active decoys`}
            />
            <Kpi
              label="Agents fingerprinted"
              value={String(data.kpis.agents_fingerprinted ?? 0)}
              hint="distinct AI agents seen in window"
            />
            <Kpi
              label="Tokens burned (est.)"
              value={(data.kpis.tokens_burned_est ?? 0).toLocaleString()}
              hint="attacker tokens spent in tarpits"
            />
          </div>
          <div className="grid gap-8 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <Section title="Events over time">
                <EventsChart data={data.events_by_classification} />
              </Section>
            </div>
            <Section title="Session classification">
              <ClassificationDonut data={data.classification_breakdown} />
            </Section>
          </div>
          <div className="grid gap-8 lg:grid-cols-2">
            <Section title="Top decoys">
              {data.top_decoys.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No decoy has been triggered yet.
                </p>
              ) : (
                <ul className="divide-y rounded-md border">
                  {data.top_decoys.map((d) => (
                    <li key={d.decoy_id}>
                      <Link
                        href={`${base}/decoys/${d.decoy_id}`}
                        className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-muted/50"
                      >
                        <span className="flex-1 truncate">{d.name}</span>
                        <span className="font-mono text-xs text-muted-foreground">
                          {d.type}
                        </span>
                        <span className="w-10 text-right font-mono text-xs">
                          {d.trigger_count}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
            <Section title="Recent alerts">
              {data.recent_alerts.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No alerts in this window.
                </p>
              ) : (
                <ul className="divide-y rounded-md border">
                  {data.recent_alerts.map((a) => (
                    <li key={a.id}>
                      <Link
                        href={
                          a.session_id
                            ? `${base}/sessions/${a.session_id}`
                            : `${base}/alerts`
                        }
                        className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-muted/50"
                      >
                        <SeverityBadge value={a.severity} />
                        <span className="flex-1 truncate">{a.title}</span>
                        <span className="text-xs">
                          <RelativeTime value={a.created_at} />
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Section>
          </div>
          {data.top_actors.length > 0 ? (
            <Section title="Top actors">
              <ul className="divide-y rounded-md border">
                {data.top_actors.map((a) => (
                  <li key={a.session_id}>
                    <Link
                      href={`${base}/sessions/${a.session_id}`}
                      className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-muted/50"
                    >
                      <ClassificationBadge value={a.classification} />
                      <span className="flex-1 font-mono text-xs">
                        {a.src_ip}
                      </span>
                      <span className="text-xs text-muted-foreground">
                        {a.event_count} events
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            </Section>
          ) : null}
        </>
      )}
    </PageBody>
  );
}
