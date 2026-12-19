// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { FlaskConicalIcon, PlayIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import {
  CardSkeleton,
  TableSkeleton,
} from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { NewRunDialog } from "@/components/lab/new-run-dialog";
import { RunStatusBadge } from "@/components/lab/run-status-badge";
import { CalibrationSection } from "@/components/lab/token-metrics";
import { Button } from "@/components/ui/button";
import {
  useLabCalibration,
  useLabRuns,
  useLabScenarios,
} from "@/hooks/use-lab";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { formatDuration } from "@/lib/format";

export default function LabPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const scenarios = useLabScenarios();
  const runs = useLabRuns(workspaceId);
  const calibration = useLabCalibration(workspaceId);
  const [open, setOpen] = useState(false);
  const [scenarioId, setScenarioId] = useState<string | null>(null);
  const scenarioName = (id: string) =>
    scenarios.data?.find((s) => s.id === id)?.name ?? id.slice(0, 8);

  function startRun(id: string | null) {
    setScenarioId(id);
    setOpen(true);
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Lab"
        description="Measure how AI agents interact with decoys in an isolated range."
        actions={
          <Button size="sm" onClick={() => startRun(null)}>
            <PlayIcon /> New run
          </Button>
        }
      />
      <section className="space-y-3">
        <h3 className="text-sm font-medium">Scenarios</h3>
        {scenarios.isLoading ? (
          <div className="grid gap-3 md:grid-cols-3">
            {[0, 1, 2].map((i) => (
              <CardSkeleton key={i} className="h-32 w-full" />
            ))}
          </div>
        ) : (scenarios.data ?? []).length === 0 ? (
          <EmptyState
            icon={FlaskConicalIcon}
            title="No scenarios available"
            description="Scenarios are provided by the lab runner."
          />
        ) : (
          <div className="grid gap-3 md:grid-cols-3">
            {scenarios.data?.map((s) => (
              <div
                key={s.id}
                className="flex flex-col gap-2 rounded-md border p-4"
              >
                <p className="text-sm font-medium">{s.name}</p>
                <p className="flex-1 text-sm text-muted-foreground">
                  {s.description}
                </p>
                <p className="text-xs text-muted-foreground">
                  {s.topology.nodes?.length ?? 0} nodes
                </p>
                <Button
                  size="sm"
                  variant="outline"
                  className="self-start"
                  onClick={() => startRun(s.id)}
                >
                  <PlayIcon /> Run
                </Button>
              </div>
            ))}
          </div>
        )}
      </section>
      <section className="space-y-3">
        <h3 className="text-sm font-medium">Runs</h3>
        {runs.isError ? (
          <ErrorState error={runs.error} onRetry={() => runs.refetch()} />
        ) : null}
        {runs.isLoading ? <TableSkeleton rows={4} /> : null}
        {!runs.isLoading && !runs.isError ? (
          <DataTable
            data={runs.items}
            footer={
              <LoadMore
                hasNextPage={runs.hasNextPage}
                isFetchingNextPage={runs.isFetchingNextPage}
                fetchNextPage={() => runs.fetchNextPage()}
              />
            }
            sortAccessors={{
              scenario: (r) => scenarioName(r.scenario_id),
              agent: (r) => r.agent_label,
              model: (r) => r.model,
              status: (r) => r.status,
              dur: (r) => r.metrics.duration_s ?? null,
              started: (r) => r.started_at,
            }}
            onRowClick={(r) =>
              router.push(`/workspaces/${workspaceId}/lab/${r.id}`)
            }
            empty={
              <EmptyState
                icon={FlaskConicalIcon}
                title="No runs yet"
                description="Start a run to see how an agent behaves against your decoys."
              />
            }
            columns={[
              {
                header: "Scenario",
                id: "scenario",
                cell: ({ row }) => scenarioName(row.original.scenario_id),
              },
              {
                header: "Agent",
                id: "agent",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {row.original.agent_label}
                  </span>
                ),
              },
              {
                header: "Model",
                id: "model",
                cell: ({ row }) => (
                  <span className="font-mono text-xs text-muted-foreground">
                    {row.original.model}
                  </span>
                ),
              },
              {
                header: "Status",
                id: "status",
                cell: ({ row }) => (
                  <RunStatusBadge value={row.original.status} />
                ),
              },
              {
                header: "Bytes/token",
                id: "bpt",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {row.original.metrics.token_measurement?.bytes_per_token_median?.toFixed(
                      2,
                    ) ?? "n/a"}
                  </span>
                ),
              },
              {
                header: "Duration",
                id: "dur",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {formatDuration(row.original.metrics.duration_s)}
                  </span>
                ),
              },
              {
                header: "Started",
                id: "started",
                cell: ({ row }) => (
                  <RelativeTime value={row.original.started_at} />
                ),
              },
            ]}
          />
        ) : null}
      </section>
      {calibration.isError ? (
        <ErrorState
          error={calibration.error}
          onRetry={() => calibration.refetch()}
        />
      ) : null}
      {calibration.data ? <CalibrationSection cal={calibration.data} /> : null}
      <NewRunDialog
        workspaceId={workspaceId}
        scenarios={scenarios.data ?? []}
        scenarioId={scenarioId}
        open={open}
        onOpenChange={setOpen}
      />
    </PageBody>
  );
}
