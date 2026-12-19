// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  CheckCircle2Icon,
  ContainerIcon,
  SearchIcon,
  XCircleIcon,
} from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import type { HoneynetCellStatus, HoneynetStatus } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  useHoneynetAttribution,
  useHoneynetCells,
  useHoneynetStatus,
  useStopCell,
} from "@/hooks/use-honeynet";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

const STATUS_VARIANT: Record<
  HoneynetCellStatus,
  "default" | "secondary" | "destructive" | "outline"
> = {
  starting: "secondary",
  running: "default",
  stopped: "outline",
  failed: "destructive",
};

function minutes(seconds: number): string {
  return seconds >= 3600
    ? `${Math.round(seconds / 360) / 10} h`
    : `${Math.round(seconds / 60)} min`;
}

function StatusCard({ status }: { status: HoneynetStatus }) {
  const pf = status.preflight;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          High-interaction cells
          <Badge variant={status.cells_allowed ? "default" : "outline"}>
            {status.cells_allowed
              ? "allowed"
              : status.enabled
                ? "blocked"
                : "disabled"}
          </Badge>
        </CardTitle>
        <CardDescription>
          {status.gate_reason}. Cells start only while the latest{" "}
          <code className="font-mono">decoy doctor --high-interaction</code> run
          passed for the current configuration.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-sm md:grid-cols-4">
          <dt className="text-muted-foreground">Runtime</dt>
          <dd className="font-mono">{status.runtime}</dd>
          <dt className="text-muted-foreground">Live cells</dt>
          <dd className="font-mono">
            {status.live_cells} (max {status.max_cells} per host)
          </dd>
          <dt className="text-muted-foreground">Lifetime</dt>
          <dd>
            {minutes(status.cell_ttl_s)}, idle after {minutes(status.idle_s)}
          </dd>
          <dt className="text-muted-foreground">Triggers</dt>
          <dd>
            {[
              status.trigger_on_l3_use ? "L3 credential use" : null,
              status.trigger_malicious > 0
                ? `malicious ≥ ${status.trigger_malicious}`
                : null,
            ]
              .filter(Boolean)
              .join(", ") || "none"}
          </dd>
          <dt className="text-muted-foreground">Egress</dt>
          <dd>
            {status.egress_proxy ? "download-only proxy" : "none (closed)"}
          </dd>
          <dt className="text-muted-foreground">Config hash</dt>
          <dd className="font-mono text-xs">
            {status.config_hash.slice(0, 12)}
          </dd>
        </dl>
        {pf ? (
          <div className="space-y-2">
            <p className="text-sm text-muted-foreground">
              Latest preflight ({pf.triggered_by}){" "}
              <RelativeTime value={pf.created_at} /> on{" "}
              <span className="font-mono">{pf.runtime_host}</span>
              {pf.config_hash !== status.config_hash
                ? ", for a previous configuration"
                : ""}
            </p>
            <ul className="space-y-1.5">
              {pf.checks.map((c) => (
                <li key={c.key} className="flex gap-2 text-sm">
                  {c.passed ? (
                    <CheckCircle2Icon className="mt-0.5 size-4 shrink-0 text-emerald-600" />
                  ) : (
                    <XCircleIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
                  )}
                  <span>
                    <span className="font-medium">{c.title}</span>
                    <span className="text-muted-foreground"> · {c.detail}</span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">
            No preflight has run yet.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

function AttributionCard({ workspaceId }: { workspaceId: string }) {
  const [draft, setDraft] = useState("");
  const [value, setValue] = useState("");
  const q = useHoneynetAttribution(workspaceId, value);
  return (
    <Card>
      <CardHeader>
        <CardTitle>Attribute leaked data</CardTitle>
        <CardDescription>
          Paste a value found outside a cell (watermark, canary id, customer
          reference, access key id, username) to find the session it came from.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setValue(draft.trim());
          }}
        >
          <Input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="TSV-…, wm…, AKIA…"
            className="font-mono"
          />
          <Button
            type="submit"
            variant="outline"
            disabled={draft.trim().length < 4}
          >
            <SearchIcon />
            Search
          </Button>
        </form>
        {q.isError ? (
          <p className="text-sm text-destructive">{apiErrorMessage(q.error)}</p>
        ) : q.data ? (
          q.data.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No cell planted this value.
            </p>
          ) : (
            <ul className="space-y-1 text-sm">
              {q.data.map((a) => (
                <li key={a.cell_id}>
                  Cell <span className="font-mono">{a.cell_key}</span> for{" "}
                  <span className="font-mono">{a.src_ips.join(", ")}</span>
                  {a.session_id ? (
                    <>
                      {" "}
                      ·{" "}
                      <Link
                        className="underline"
                        href={`/workspaces/${workspaceId}/sessions/${a.session_id}`}
                      >
                        session
                      </Link>
                    </>
                  ) : null}
                </li>
              ))}
            </ul>
          )
        ) : null}
      </CardContent>
    </Card>
  );
}

export default function HoneynetPage() {
  const workspaceId = useWorkspaceId();
  const status = useHoneynetStatus(workspaceId);
  const cells = useHoneynetCells(workspaceId);
  const stop = useStopCell(workspaceId);

  return (
    <PageBody wide>
      <PageHeader
        title="Honeynet"
        description="Disposable per-attacker cells (web app, internal host, database, domain controller, metadata service) in a gVisor sandbox without egress. Off by default and gated by a mandatory preflight."
      />
      <div className="grid gap-4 lg:grid-cols-[2fr_1fr]">
        {status.isError ? (
          <ErrorState error={status.error} onRetry={() => status.refetch()} />
        ) : status.data ? (
          <StatusCard status={status.data} />
        ) : (
          <TableSkeleton />
        )}
        <AttributionCard workspaceId={workspaceId} />
      </div>
      {cells.isError ? (
        <ErrorState error={cells.error} onRetry={() => cells.refetch()} />
      ) : cells.isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={cells.items}
          footer={
            <LoadMore
              hasNextPage={cells.hasNextPage}
              isFetchingNextPage={cells.isFetchingNextPage}
              fetchNextPage={() => cells.fetchNextPage()}
            />
          }
          empty={
            <EmptyState
              icon={ContainerIcon}
              title="No cells yet"
              description="A cell starts when a session uses an L3 credential or crosses the malicious threshold, once the preflight passed."
            />
          }
          columns={[
            {
              header: "Cell",
              id: "cell",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <p className="font-mono text-sm">{row.original.cell_key}</p>
                  <p className="font-mono text-xs text-muted-foreground">
                    {row.original.src_ips.join(", ")}
                  </p>
                </div>
              ),
            },
            {
              header: "Status",
              id: "status",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <Badge variant={STATUS_VARIANT[row.original.status]}>
                    {row.original.status}
                  </Badge>
                  {row.original.stop_reason ? (
                    <p className="text-xs text-muted-foreground">
                      {row.original.stop_reason}
                    </p>
                  ) : null}
                </div>
              ),
            },
            {
              header: "Trigger",
              id: "trigger",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.trigger}
                </span>
              ),
            },
            {
              header: "Session",
              id: "session",
              cell: ({ row }) =>
                row.original.session_id ? (
                  <Link
                    className="font-mono text-xs underline"
                    href={`/workspaces/${workspaceId}/sessions/${row.original.session_id}`}
                  >
                    {row.original.session_id.slice(-8)}
                  </Link>
                ) : null,
            },
            {
              header: "Watermark",
              id: "watermark",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.watermark} · {row.original.marker_count} markers
                </span>
              ),
            },
            {
              header: "Last activity",
              id: "activity",
              cell: ({ row }) => (
                <RelativeTime value={row.original.last_activity_at} />
              ),
            },
            {
              header: "Expires",
              id: "expires",
              cell: ({ row }) => (
                <RelativeTime value={row.original.expires_at} />
              ),
            },
            {
              header: "",
              id: "actions",
              cell: ({ row }) =>
                row.original.status === "running" ||
                row.original.status === "starting" ? (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={stop.isPending}
                    onClick={() =>
                      stop.mutate(row.original.id, {
                        onSuccess: () =>
                          toast.success("Cell stopping; routing ends now"),
                        onError: (e) => toast.error(apiErrorMessage(e)),
                      })
                    }
                  >
                    Stop
                  </Button>
                ) : row.original.error ? (
                  <span className="text-xs text-destructive">
                    {row.original.error.slice(0, 80)}
                  </span>
                ) : null,
            },
          ]}
        />
      )}
    </PageBody>
  );
}
