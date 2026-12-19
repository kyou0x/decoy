// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon, CrosshairIcon } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { toast } from "sonner";
import type { HuntIndicators } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  HUNT_STATUS_LABEL,
  INDICATOR_LABEL,
  useCreateHunt,
  useHunt,
} from "@/hooks/use-analytics";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

const INDICATOR_ROWS: [keyof HuntIndicators, string][] = [
  ["src_ips", "Attacker addresses"],
  ["canaries", "Canary ids"],
  ["decoy_hosts", "Decoy hostnames"],
  ["ja4", "JA4"],
  ["ja4h", "JA4H"],
  ["user_agents", "User-Agents"],
];

export default function HuntPage() {
  const workspaceId = useWorkspaceId();
  const { huntId } = useParams<{ huntId: string }>();
  const hunt = useHunt(workspaceId, huntId);
  const rerun = useCreateHunt(workspaceId);

  if (hunt.isError)
    return (
      <PageBody>
        <ErrorState error={hunt.error} onRetry={() => hunt.refetch()} />
      </PageBody>
    );
  const h = hunt.data;
  return (
    <PageBody wide>
      <Link
        href={`/workspaces/${workspaceId}/hunts`}
        className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
      >
        <ArrowLeftIcon className="size-3" /> Hunts
      </Link>
      {!h ? (
        <Skeleton className="h-24 w-full" />
      ) : (
        <>
          <PageHeader
            title={
              h.patient_zero_host
                ? `Patient zero: ${h.patient_zero_host}`
                : "Retro-hunt"
            }
            description={`${HUNT_STATUS_LABEL[h.status]} · ${h.hit_count} hit(s)${h.truncated ? " (row cap reached, more telemetry matched)" : ""} · telemetry from ${new Date(h.window_start).toLocaleString()}${h.window_end ? ` to ${new Date(h.window_end).toLocaleString()}` : ""}.`}
            actions={
              h.session_id ? (
                <>
                  <Button asChild size="sm" variant="outline">
                    <Link
                      href={`/workspaces/${workspaceId}/sessions/${h.session_id}`}
                    >
                      Session
                    </Link>
                  </Button>
                  <Button
                    size="sm"
                    disabled={
                      rerun.isPending ||
                      h.status === "running" ||
                      h.status === "queued"
                    }
                    onClick={() =>
                      rerun.mutate(h.session_id ?? "", {
                        onSuccess: () => {
                          toast.success("Retro-hunt queued");
                          hunt.refetch();
                        },
                        onError: (e) => toast.error(apiErrorMessage(e)),
                      })
                    }
                  >
                    Hunt again
                  </Button>
                </>
              ) : null
            }
          />
          {h.error ? (
            <p className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs">
              Last attempt ({h.attempts}) failed: {h.error}
            </p>
          ) : null}
          <dl className="grid max-w-3xl grid-cols-[10rem_1fr] gap-x-4 gap-y-1.5 text-xs">
            {INDICATOR_ROWS.map(([key, label]) => (
              <div key={key} className="contents">
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="font-mono break-all">
                  {(h.indicators[key] ?? []).join(", ") || "—"}
                </dd>
              </div>
            ))}
          </dl>
          <DataTable
            data={h.hits}
            sortAccessors={{
              first: (x) => x.first_seen_at,
              count: (x) => x.count,
            }}
            empty={
              <EmptyState
                icon={CrosshairIcon}
                title={
                  h.status === "done" ? "No telemetry matched" : "Not run yet"
                }
                description="Hosts that contacted the attacker, resolved a canary or decoy name, or reused its client fingerprint appear here, earliest first."
              />
            }
            columns={[
              {
                header: "#",
                id: "rank",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {row.original.candidate_rank ?? ""}
                  </span>
                ),
              },
              {
                header: "Host",
                id: "host",
                cell: ({ row }) => (
                  <div className="space-y-0.5">
                    <p className="font-mono text-sm">
                      {row.original.host_ip || row.original.hostname}
                    </p>
                    <p className="text-xs text-muted-foreground">
                      {row.original.host_ip ? row.original.hostname : ""}
                      {row.original.internal ? "" : " external"}
                    </p>
                  </div>
                ),
              },
              {
                header: "Matched",
                id: "kind",
                cell: ({ row }) => (
                  <div className="space-y-0.5">
                    <Badge variant="secondary" className="text-[10px]">
                      {INDICATOR_LABEL[row.original.indicator_kind]}
                    </Badge>
                    <p className="max-w-[18rem] truncate font-mono text-[11px] text-muted-foreground">
                      {row.original.indicator}
                    </p>
                  </div>
                ),
              },
              {
                header: "Telemetry",
                id: "telemetry",
                cell: ({ row }) => (
                  <div className="space-y-0.5">
                    <p className="font-mono text-xs">
                      {row.original.telemetry}
                    </p>
                    <p className="max-w-[22rem] truncate font-mono text-[11px] text-muted-foreground">
                      {row.original.detail}
                    </p>
                  </div>
                ),
              },
              {
                header: "Count",
                id: "count",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {row.original.count}
                  </span>
                ),
              },
              {
                header: "First seen",
                id: "first",
                cell: ({ row }) => (
                  <span
                    title={new Date(
                      row.original.first_seen_at,
                    ).toLocaleString()}
                  >
                    <RelativeTime value={row.original.first_seen_at} />
                  </span>
                ),
              },
              {
                header: "Last seen",
                id: "last",
                cell: ({ row }) => (
                  <RelativeTime value={row.original.last_seen_at} />
                ),
              },
            ]}
          />
        </>
      )}
    </PageBody>
  );
}
