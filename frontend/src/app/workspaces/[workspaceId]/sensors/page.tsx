"use client";

import { PlusIcon, RadarIcon } from "lucide-react";
import { useState } from "react";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { EnrollSensorDialog } from "@/components/sensors/enroll-sensor-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useSensors } from "@/hooks/use-sensors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

export default function SensorsPage() {
  const workspaceId = useWorkspaceId();
  const sensors = useSensors(workspaceId);
  const { data, isLoading } = sensors;
  const [open, setOpen] = useState(false);

  const enroll = (
    <Button size="sm" onClick={() => setOpen(true)}>
      <PlusIcon /> Enroll sensor
    </Button>
  );

  return (
    <PageBody wide>
      <PageHeader
        title="Sensors"
        description="Trap and SSH sensors that serve decoys and report events."
        actions={enroll}
      />
      {sensors.isError ? (
        <ErrorState error={sensors.error} onRetry={() => sensors.refetch()} />
      ) : null}
      {isLoading ? <TableSkeleton rows={3} /> : null}
      {!isLoading && !sensors.isError ? (
        <DataTable
          data={data ?? []}
          empty={
            <EmptyState
              icon={RadarIcon}
              title="No sensors enrolled"
              description="Enroll a sensor to start serving decoys."
              action={enroll}
            />
          }
          columns={[
            {
              header: "Name",
              id: "name",
              cell: ({ row }) => (
                <span className="font-medium">{row.original.name}</span>
              ),
            },
            {
              header: "Kind",
              id: "kind",
              cell: ({ row }) => (
                <Badge variant="outline">{row.original.kind}</Badge>
              ),
            },
            {
              header: "Status",
              id: "status",
              cell: ({ row }) => {
                const st = row.original.status;
                return (
                  <span className="inline-flex items-center gap-1.5 text-xs">
                    <span
                      className={
                        st === "online"
                          ? "size-2 rounded-full bg-success"
                          : st === "pending"
                            ? "size-2 rounded-full bg-sev-medium"
                            : "size-2 rounded-full bg-muted-foreground"
                      }
                    />
                    {st}
                  </span>
                );
              },
            },
            {
              header: "Version",
              id: "version",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.version ?? "n/a"}
                </span>
              ),
            },
            {
              header: "Last seen",
              id: "seen",
              cell: ({ row }) => (
                <RelativeTime value={row.original.last_seen_at} />
              ),
            },
            {
              header: "Queue",
              id: "queue",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.metadata.queue_depth ?? 0}
                </span>
              ),
            },
          ]}
        />
      ) : null}
      <EnrollSensorDialog
        workspaceId={workspaceId}
        open={open}
        onOpenChange={setOpen}
      />
    </PageBody>
  );
}
