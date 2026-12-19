// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { SirenIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import type { Severity } from "@/client/types.gen";
import { SeverityBadge } from "@/components/alerts/severity-badge";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { Badge } from "@/components/ui/badge";
import { useIncidents } from "@/hooks/use-incidents";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

const SEV_RANK: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export default function IncidentsPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const incidents = useIncidents(workspaceId);

  return (
    <PageBody wide>
      <PageHeader
        title="Incidents"
        description="Operations the engine linked to one operator, plus single sessions outside any operation that raised a high or critical alert."
      />
      {incidents.isError ? (
        <ErrorState
          error={incidents.error}
          onRetry={() => incidents.refetch()}
        />
      ) : incidents.isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={incidents.items}
          onRowClick={(i) =>
            router.push(`/workspaces/${workspaceId}/incidents/${i.id}`)
          }
          footer={
            <LoadMore
              hasNextPage={incidents.hasNextPage}
              isFetchingNextPage={incidents.isFetchingNextPage}
              fetchNextPage={() => incidents.fetchNextPage()}
            />
          }
          sortAccessors={{
            severity: (i) => SEV_RANK[i.severity],
            sessions: (i) => i.session_count,
            alerts: (i) => i.alert_count,
            score: (i) => i.score,
            seen: (i) => i.last_seen_at,
          }}
          empty={
            <EmptyState
              icon={SirenIcon}
              title="No incidents yet"
              description="An incident opens when the engine links sessions into an operation, or when a session outside any operation raises a high or critical alert."
            />
          }
          columns={[
            {
              header: "Incident",
              id: "title",
              cell: ({ row }) => (
                <div className="max-w-[28rem] space-y-0.5">
                  <p className="truncate text-sm font-medium">
                    {row.original.title}
                  </p>
                  <p className="font-mono text-xs text-muted-foreground">
                    {row.original.label} &middot;{" "}
                    {row.original.src_ips.slice(0, 3).join(", ")}
                    {row.original.src_ips.length > 3
                      ? ` +${row.original.src_ips.length - 3}`
                      : ""}
                  </p>
                </div>
              ),
            },
            {
              header: "Severity",
              id: "severity",
              cell: ({ row }) => (
                <SeverityBadge value={row.original.severity} />
              ),
            },
            {
              header: "Class",
              id: "class",
              cell: ({ row }) => (
                <ClassificationBadge value={row.original.classification} />
              ),
            },
            {
              header: "Status",
              id: "status",
              cell: ({ row }) => (
                <Badge
                  variant={
                    row.original.status === "active" ? "default" : "secondary"
                  }
                >
                  {row.original.status}
                </Badge>
              ),
            },
            {
              header: "Sessions",
              id: "sessions",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.session_count}
                </span>
              ),
            },
            {
              header: "Alerts",
              id: "alerts",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.open_alert_count} open /{" "}
                  {row.original.alert_count}
                </span>
              ),
            },
            {
              header: "Techniques",
              id: "techniques",
              cell: ({ row }) => (
                <div className="flex max-w-[16rem] flex-wrap gap-1">
                  {row.original.techniques.slice(0, 4).map((t) => (
                    <Badge
                      key={t}
                      variant="outline"
                      className="font-mono text-[10px]"
                    >
                      {t}
                    </Badge>
                  ))}
                </div>
              ),
            },
            {
              header: "Malicious",
              id: "score",
              cell: ({ row }) => <ScoreBar score={row.original.score} />,
            },
            {
              header: "Last seen",
              id: "seen",
              cell: ({ row }) => (
                <RelativeTime value={row.original.last_seen_at} />
              ),
            },
          ]}
        />
      )}
    </PageBody>
  );
}
