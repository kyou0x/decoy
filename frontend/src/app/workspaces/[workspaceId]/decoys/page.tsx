// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { PlusIcon, SearchIcon, ShieldAlertIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { CreateDecoyDialog } from "@/components/decoys/create-decoy-dialog";
import { DecoyStatusBadge } from "@/components/decoys/decoy-status-badge";
import { DecoyTypeIcon } from "@/components/decoys/decoy-type-icon";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useDecoys } from "@/hooks/use-decoys";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

export default function DecoysPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const decoys = useDecoys(workspaceId);
  const { items: data, isLoading } = decoys;
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");

  const rows = useMemo(
    () =>
      data.filter(
        (d) =>
          !search ||
          d.name.toLowerCase().includes(search.toLowerCase()) ||
          d.type.includes(search.toLowerCase()),
      ),
    [data, search],
  );

  const create = (
    <Button size="sm" onClick={() => setOpen(true)}>
      <PlusIcon /> Create decoy
    </Button>
  );

  return (
    <PageBody wide>
      <PageHeader
        title="Decoys"
        description="Honeytokens and honeypots planted across your attack surface."
        actions={create}
      />
      <div className="relative w-64">
        <SearchIcon className="absolute top-2 left-2.5 size-4 text-muted-foreground" />
        <Input
          className="pl-8"
          placeholder="Search decoys"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>
      {decoys.isError ? (
        <ErrorState error={decoys.error} onRetry={() => decoys.refetch()} />
      ) : null}
      {isLoading ? <TableSkeleton /> : null}
      {!isLoading && !decoys.isError ? (
        <DataTable
          data={rows}
          footer={
            <LoadMore
              hasNextPage={decoys.hasNextPage}
              isFetchingNextPage={decoys.isFetchingNextPage}
              fetchNextPage={() => decoys.fetchNextPage()}
            />
          }
          sortAccessors={{
            name: (d) => d.name.toLowerCase(),
            type: (d) => d.type,
            status: (d) => d.status,
            last: (d) => d.last_triggered_at,
            count: (d) => d.trigger_count,
          }}
          onRowClick={(d) =>
            router.push(`/workspaces/${workspaceId}/decoys/${d.id}`)
          }
          empty={
            <EmptyState
              icon={ShieldAlertIcon}
              title="No decoys yet"
              description="Create your first decoy and plant it where an attacker would look."
              action={create}
            />
          }
          columns={[
            {
              header: "Name",
              id: "name",
              cell: ({ row }) => (
                <span className="flex items-center gap-2 font-medium">
                  <DecoyTypeIcon
                    type={row.original.type}
                    className="size-4 text-muted-foreground"
                  />
                  {row.original.name}
                </span>
              ),
            },
            {
              header: "Type",
              id: "type",
              cell: ({ row }) => (
                <span className="font-mono text-xs text-muted-foreground">
                  {row.original.type}
                </span>
              ),
            },
            {
              header: "Status",
              id: "status",
              cell: ({ row }) => (
                <DecoyStatusBadge value={row.original.status} />
              ),
            },
            {
              header: "Placement",
              id: "placement",
              cell: ({ row }) => (
                <span className="text-muted-foreground">
                  {row.original.placement ?? "n/a"}
                </span>
              ),
            },
            {
              header: "Last triggered",
              id: "last",
              cell: ({ row }) => (
                <RelativeTime value={row.original.last_triggered_at} />
              ),
            },
            {
              header: "Triggers",
              id: "count",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.trigger_count}
                </span>
              ),
            },
          ]}
        />
      ) : null}
      <CreateDecoyDialog
        workspaceId={workspaceId}
        open={open}
        onOpenChange={setOpen}
      />
    </PageBody>
  );
}
