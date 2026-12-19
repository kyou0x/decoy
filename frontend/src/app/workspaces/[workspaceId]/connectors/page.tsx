// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { MoreHorizontalIcon, PlugIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type {
  ConnectorActionStatus,
  ConnectorKind,
  ConnectorRead,
} from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import {
  ConnectorDialog,
  MODE_META,
} from "@/components/connectors/connector-dialog";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  useConnectorActions,
  useConnectorCatalog,
  useConnectors,
  useDecideAction,
  useDeleteConnector,
  useSaveConnector,
} from "@/hooks/use-connectors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

const ACTION_FILTERS: {
  value: string;
  label: string;
  status?: ConnectorActionStatus[];
}[] = [
  { value: "proposed", label: "To approve", status: ["proposed"] },
  { value: "all", label: "All" },
];

export default function ConnectorsPage() {
  const workspaceId = useWorkspaceId();
  const catalog = useConnectorCatalog(workspaceId);
  const connectors = useConnectors(workspaceId);
  const save = useSaveConnector(workspaceId);
  const remove = useDeleteConnector(workspaceId);
  const decide = useDecideAction(workspaceId);
  const [filter, setFilter] = useState("proposed");
  const actions = useConnectorActions(
    workspaceId,
    ACTION_FILTERS.find((f) => f.value === filter)?.status,
  );
  const [editing, setEditing] = useState<{
    kind: ConnectorKind;
    existing: ConnectorRead | null;
  } | null>(null);
  const kinds = new Map((catalog.data ?? []).map((k) => [k.key, k]));
  const names = new Map((connectors.data ?? []).map((c) => [c.id, c.name]));

  function onDecide(id: string, approve: boolean) {
    decide.mutate(
      { id, approve },
      {
        onSuccess: () =>
          toast.success(
            approve ? "Approved: runs on the next sweep" : "Rejected",
          ),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Connectors"
        description="Enrich indicators and share or act on them in external services, with your own keys. Actions start as dry runs."
      />
      {catalog.isError ? (
        <ErrorState error={catalog.error} onRetry={() => catalog.refetch()} />
      ) : null}
      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(catalog.data ?? []).map((k) => (
          <div
            key={k.key}
            className="flex flex-col gap-2 rounded-md border p-4"
          >
            <div className="flex items-center gap-2">
              <PlugIcon className="size-4 text-muted-foreground" />
              <a
                href={k.homepage}
                target="_blank"
                rel="noreferrer"
                className="text-sm font-medium hover:underline"
              >
                {k.name}
              </a>
              <div className="ml-auto flex gap-1">
                {k.capabilities.map((c) => (
                  <Badge key={c} variant="outline" className="text-[10px]">
                    {c}
                  </Badge>
                ))}
              </div>
            </div>
            <p className="flex-1 text-xs text-muted-foreground">
              {k.description}
            </p>
            <div className="flex justify-end">
              <Button
                size="sm"
                variant="outline"
                onClick={() => setEditing({ kind: k, existing: null })}
              >
                Add
              </Button>
            </div>
          </div>
        ))}
      </div>

      <h2 className="text-sm font-medium">Configured</h2>
      <DataTable
        data={connectors.data ?? []}
        empty={
          <EmptyState
            icon={PlugIcon}
            title="No connectors yet"
            description="Add one from the catalog above. Lookups run on the worker's next sweep."
          />
        }
        columns={[
          {
            header: "Connector",
            id: "name",
            cell: ({ row }) => (
              <div className="space-y-0.5">
                <p className="font-medium">{row.original.name}</p>
                <p className="text-xs text-muted-foreground">
                  {kinds.get(row.original.kind)?.name ?? row.original.kind}
                  {row.original.available ? "" : " (not installed)"}
                </p>
              </div>
            ),
          },
          {
            header: "Capabilities",
            id: "caps",
            cell: ({ row }) => (
              <div className="flex gap-1">
                {row.original.capabilities.map((c) => (
                  <Badge key={c} variant="outline" className="text-[10px]">
                    {c}
                  </Badge>
                ))}
              </div>
            ),
          },
          {
            header: "Actions",
            id: "mode",
            cell: ({ row }) =>
              row.original.capabilities.some((c) => c !== "enrich") ? (
                <span className="text-xs">
                  {MODE_META[row.original.mode].label}
                </span>
              ) : (
                <span className="text-xs text-muted-foreground">n/a</span>
              ),
          },
          {
            header: "Today",
            id: "usage",
            cell: ({ row }) => {
              const today = new Date().toISOString().slice(0, 10);
              const used =
                row.original.usage_day === today ? row.original.usage_count : 0;
              return (
                <span className="font-mono text-xs">
                  {used}/{row.original.daily_quota}
                </span>
              );
            },
          },
          {
            header: "Status",
            id: "status",
            cell: ({ row }) =>
              row.original.last_status ? (
                <Badge
                  variant={
                    row.original.last_status === "success"
                      ? "secondary"
                      : "destructive"
                  }
                  title={row.original.last_error ?? undefined}
                >
                  {row.original.last_status}
                </Badge>
              ) : (
                <span className="text-xs text-muted-foreground">waiting</span>
              ),
          },
          {
            header: "Enabled",
            id: "enabled",
            cell: ({ row }) => (
              <Switch
                checked={row.original.enabled}
                aria-label={`Enable ${row.original.name}`}
                onCheckedChange={(enabled) =>
                  save.mutate(
                    { id: row.original.id, body: { enabled } },
                    { onError: (e) => toast.error(apiErrorMessage(e)) },
                  )
                }
              />
            ),
          },
          {
            header: "",
            id: "menu",
            cell: ({ row }) => {
              const kind = kinds.get(row.original.kind);
              return (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Actions for ${row.original.name}`}
                    >
                      <MoreHorizontalIcon />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    {kind ? (
                      <DropdownMenuItem
                        onSelect={() =>
                          setEditing({ kind, existing: row.original })
                        }
                      >
                        Configure
                      </DropdownMenuItem>
                    ) : null}
                    <DropdownMenuItem
                      variant="destructive"
                      onSelect={() =>
                        remove.mutate(row.original.id, {
                          onSuccess: () => toast.success("Connector deleted"),
                          onError: (e) => toast.error(apiErrorMessage(e)),
                        })
                      }
                    >
                      Delete
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              );
            },
          },
        ]}
      />

      <div className="flex items-center gap-3">
        <h2 className="text-sm font-medium">Share and respond actions</h2>
        <Tabs value={filter} onValueChange={setFilter}>
          <TabsList variant="line">
            {ACTION_FILTERS.map((f) => (
              <TabsTrigger key={f.value} value={f.value}>
                {f.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      </div>
      {actions.isError ? (
        <ErrorState error={actions.error} onRetry={() => actions.refetch()} />
      ) : (
        <DataTable
          data={actions.data ?? []}
          empty={
            <EmptyState
              icon={PlugIcon}
              title="Nothing to review"
              description="Alerts at or above a connector's severity propose actions for the attacker's addresses."
            />
          }
          columns={[
            {
              header: "When",
              id: "when",
              cell: ({ row }) => (
                <RelativeTime value={row.original.created_at} />
              ),
            },
            {
              header: "Connector",
              id: "connector",
              cell: ({ row }) => (
                <span className="text-xs">
                  {names.get(row.original.connector_id) ?? "deleted"}
                </span>
              ),
            },
            {
              header: "Action",
              id: "action",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.action} {row.original.target}
                </span>
              ),
            },
            {
              header: "Why",
              id: "why",
              cell: ({ row }) => (
                <span className="text-xs text-muted-foreground">
                  {String(
                    (
                      row.original.request.context as
                        | { alert?: string }
                        | undefined
                    )?.alert ?? "",
                  )}
                </span>
              ),
            },
            {
              header: "Status",
              id: "status",
              cell: ({ row }) => (
                <Badge
                  variant="outline"
                  title={row.original.detail ?? undefined}
                >
                  {row.original.status.replace("_", " ")}
                </Badge>
              ),
            },
            {
              header: "",
              id: "decide",
              cell: ({ row }) =>
                row.original.status === "proposed" ||
                row.original.status === "failed" ? (
                  <div className="flex gap-1">
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => onDecide(row.original.id, true)}
                    >
                      {row.original.status === "failed" ? "Retry" : "Approve"}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => onDecide(row.original.id, false)}
                    >
                      Reject
                    </Button>
                  </div>
                ) : null,
            },
          ]}
        />
      )}
      <ConnectorDialog
        workspaceId={workspaceId}
        kind={editing?.kind ?? null}
        existing={editing?.existing ?? null}
        open={editing !== null}
        onOpenChange={(open) => {
          if (!open) setEditing(null);
        }}
      />
    </PageBody>
  );
}
