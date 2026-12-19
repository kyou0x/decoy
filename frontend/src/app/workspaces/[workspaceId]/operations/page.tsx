// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { WaypointsIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { ScoreBar } from "@/components/scores/score-bar";
import { Badge } from "@/components/ui/badge";
import { useOperations } from "@/hooks/use-operations";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

export default function OperationsPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const ops = useOperations(workspaceId);

  return (
    <PageBody wide>
      <PageHeader
        title="Operations"
        description="Sessions linked to one operator by a shared handoff or decoy credential, address or network, with matching tooling and timing."
      />
      {ops.isError ? (
        <ErrorState error={ops.error} onRetry={() => ops.refetch()} />
      ) : ops.isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={ops.items}
          onRowClick={(o) =>
            router.push(`/workspaces/${workspaceId}/operations/${o.id}`)
          }
          footer={
            <LoadMore
              hasNextPage={ops.hasNextPage}
              isFetchingNextPage={ops.isFetchingNextPage}
              fetchNextPage={() => ops.fetchNextPage()}
            />
          }
          sortAccessors={{
            sessions: (o) => o.session_count,
            malicious: (o) => o.max_malicious,
            seen: (o) => o.last_seen_at,
          }}
          empty={
            <EmptyState
              icon={WaypointsIcon}
              title="No operations yet"
              description="The engine links sessions every few minutes once two or more of them share an operator."
            />
          }
          columns={[
            {
              header: "Operation",
              id: "label",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <p className="font-mono text-sm font-medium">
                    {row.original.label}
                  </p>
                  <p className="font-mono text-xs text-muted-foreground">
                    {row.original.src_ips.slice(0, 3).join(", ")}
                    {row.original.src_ips.length > 3
                      ? ` +${row.original.src_ips.length - 3}`
                      : ""}
                  </p>
                </div>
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
              header: "Techniques",
              id: "techniques",
              cell: ({ row }) => (
                <div className="flex max-w-[20rem] flex-wrap gap-1">
                  {row.original.techniques.slice(0, 6).map((t) => (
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
              id: "malicious",
              cell: ({ row }) => (
                <ScoreBar score={row.original.max_malicious} />
              ),
            },
            {
              header: "First seen",
              id: "first",
              cell: ({ row }) => (
                <RelativeTime value={row.original.first_seen_at} />
              ),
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
