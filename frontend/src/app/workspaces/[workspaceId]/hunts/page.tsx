// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ActivityIcon, CrosshairIcon, DatabaseIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import type { AnalyticsHealth, Severity } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  DETECTOR_LABEL,
  HUNT_STATUS_LABEL,
  useAnalyticsHealth,
  useFindings,
  useHunts,
} from "@/hooks/use-analytics";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { formatBytes } from "@/lib/format";

const SEVERITY_VARIANT: Record<
  Severity,
  "outline" | "secondary" | "destructive"
> = {
  low: "outline",
  medium: "secondary",
  high: "destructive",
  critical: "destructive",
};

function HealthBanner({ health }: { health: AnalyticsHealth }) {
  if (!health.enabled)
    return (
      <EmptyState
        icon={DatabaseIcon}
        title="Analytics plane is off"
        description="Set DECOY__CLICKHOUSE_URL (and start the `analytics` Compose profile or point at your ClickHouse) to hunt patient zero and run the telemetry detectors. See docs/analytics.md."
      />
    );
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-md border bg-card px-4 py-3 text-xs">
      <span className="flex items-center gap-2">
        <span
          className={
            health.reachable
              ? "size-2 rounded-full bg-emerald-500"
              : "size-2 rounded-full bg-destructive"
          }
        />
        {health.reachable
          ? `ClickHouse ${health.version ?? ""} (${health.database})`
          : `ClickHouse unreachable: ${health.error ?? "unknown error"}`}
      </span>
      {(health.tables ?? []).map((t) => (
        <span key={t.table} className="text-muted-foreground">
          <span className="font-mono text-foreground">{t.table}</span>{" "}
          {t.rows.toLocaleString()} rows, {formatBytes(t.bytes)}
          {t.latest ? (
            <>
              , last write <RelativeTime value={t.latest} />
            </>
          ) : null}
        </span>
      ))}
      <span className="text-muted-foreground">
        Lookback {health.hunt_lookback_days} d · {health.hunts_queued} queued ·{" "}
        {health.hunts_failed} failed
      </span>
      <span className="text-muted-foreground">
        Detectors{" "}
        {health.detectors_enabled
          ? `on (${health.window_rules} window rules${health.model_id ? `, model ${health.model_id}` : ""})`
          : "off"}
      </span>
    </div>
  );
}

function HuntsTable({ workspaceId }: { workspaceId: string }) {
  const router = useRouter();
  const hunts = useHunts(workspaceId);
  if (hunts.isError)
    return <ErrorState error={hunts.error} onRetry={() => hunts.refetch()} />;
  if (hunts.isLoading) return <TableSkeleton />;
  return (
    <DataTable
      data={hunts.items}
      onRowClick={(h) =>
        router.push(`/workspaces/${workspaceId}/hunts/${h.id}`)
      }
      footer={
        <LoadMore
          hasNextPage={hunts.hasNextPage}
          isFetchingNextPage={hunts.isFetchingNextPage}
          fetchNextPage={() => hunts.fetchNextPage()}
        />
      }
      sortAccessors={{
        hits: (h) => h.hit_count,
        first: (h) => h.patient_zero_first_seen ?? null,
        queued: (h) => h.queued_at,
      }}
      empty={
        <EmptyState
          icon={CrosshairIcon}
          title="No hunts yet"
          description="A hunt is queued automatically when a session touches a decoy, or from a session's Patient zero panel."
        />
      }
      columns={[
        {
          header: "Patient zero",
          id: "pz",
          cell: ({ row }) => (
            <span className="font-mono text-sm">
              {row.original.patient_zero_host ?? "—"}
            </span>
          ),
        },
        {
          header: "First seen",
          id: "first",
          cell: ({ row }) => (
            <RelativeTime value={row.original.patient_zero_first_seen} />
          ),
        },
        {
          header: "Attacker",
          id: "attacker",
          cell: ({ row }) => (
            <span className="font-mono text-xs text-muted-foreground">
              {(row.original.indicators.src_ips ?? []).slice(0, 2).join(", ")}
            </span>
          ),
        },
        {
          header: "Hits",
          id: "hits",
          cell: ({ row }) => (
            <span className="font-mono text-xs">
              {row.original.hit_count}
              {row.original.truncated ? "+" : ""}
            </span>
          ),
        },
        {
          header: "Status",
          id: "status",
          cell: ({ row }) => (
            <Badge
              variant={
                row.original.status === "failed" ? "destructive" : "outline"
              }
              className="text-[10px]"
              title={row.original.error ?? undefined}
            >
              {HUNT_STATUS_LABEL[row.original.status]}
            </Badge>
          ),
        },
        {
          header: "Queued",
          id: "queued",
          cell: ({ row }) => <RelativeTime value={row.original.queued_at} />,
        },
      ]}
    />
  );
}

function FindingsTable({ workspaceId }: { workspaceId: string }) {
  const findings = useFindings(workspaceId);
  if (findings.isError)
    return (
      <ErrorState error={findings.error} onRetry={() => findings.refetch()} />
    );
  if (findings.isLoading) return <TableSkeleton />;
  return (
    <DataTable
      data={findings.items}
      footer={
        <LoadMore
          hasNextPage={findings.hasNextPage}
          isFetchingNextPage={findings.isFetchingNextPage}
          fetchNextPage={() => findings.fetchNextPage()}
        />
      }
      sortAccessors={{
        score: (f) => f.score,
        window: (f) => f.window_start,
      }}
      empty={
        <EmptyState
          icon={ActivityIcon}
          title="No detections"
          description="Window rules, per-host baselines and the Isolation Forest run on each closed telemetry window."
        />
      }
      columns={[
        {
          header: "Host",
          id: "host",
          cell: ({ row }) => (
            <div className="space-y-0.5">
              <p className="font-mono text-sm">{row.original.host}</p>
              {row.original.hostname ? (
                <p className="text-xs text-muted-foreground">
                  {row.original.hostname}
                </p>
              ) : null}
            </div>
          ),
        },
        {
          header: "Detector",
          id: "detector",
          cell: ({ row }) => (
            <div className="space-y-0.5">
              <Badge variant="outline" className="text-[10px]">
                {DETECTOR_LABEL[row.original.detector]}
              </Badge>
              <p className="font-mono text-[11px] text-muted-foreground">
                {row.original.key}
              </p>
            </div>
          ),
        },
        {
          header: "Why",
          id: "why",
          cell: ({ row }) => (
            <div className="max-w-[28rem] space-y-0.5 text-xs">
              <p>{row.original.explanation.summary}</p>
              {(row.original.explanation.items ?? []).slice(0, 3).map((i) => (
                <p key={i.feature} className="text-muted-foreground">
                  {i.detail}
                </p>
              ))}
            </div>
          ),
        },
        {
          header: "Severity",
          id: "severity",
          cell: ({ row }) => (
            <Badge
              variant={SEVERITY_VARIANT[row.original.severity]}
              className="text-[10px]"
            >
              {row.original.severity}
            </Badge>
          ),
        },
        {
          header: "Score",
          id: "score",
          cell: ({ row }) => (
            <span className="font-mono text-xs">
              {row.original.score.toFixed(2)}
            </span>
          ),
        },
        {
          header: "Window",
          id: "window",
          cell: ({ row }) => <RelativeTime value={row.original.window_start} />,
        },
      ]}
    />
  );
}

export default function HuntsPage() {
  const workspaceId = useWorkspaceId();
  const health = useAnalyticsHealth(workspaceId);
  return (
    <PageBody wide>
      <PageHeader
        title="Hunts"
        description="Patient-zero retro-hunts over network telemetry for every session that touched a decoy, and telemetry detector findings."
      />
      {health.isError ? (
        <ErrorState error={health.error} onRetry={() => health.refetch()} />
      ) : health.data ? (
        <HealthBanner health={health.data} />
      ) : null}
      <Tabs defaultValue="hunts">
        <TabsList>
          <TabsTrigger value="hunts">Hunts</TabsTrigger>
          <TabsTrigger value="detections">Detections</TabsTrigger>
        </TabsList>
        <TabsContent value="hunts" className="mt-4">
          <HuntsTable workspaceId={workspaceId} />
        </TabsContent>
        <TabsContent value="detections" className="mt-4">
          <FindingsTable workspaceId={workspaceId} />
        </TabsContent>
      </Tabs>
    </PageBody>
  );
}
