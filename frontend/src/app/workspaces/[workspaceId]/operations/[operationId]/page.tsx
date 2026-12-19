// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { PatientZeroPanel } from "@/components/analytics/patient-zero";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { DataTable } from "@/components/data-table/data-table";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { IntentBadge } from "@/components/sessions/intent-badge";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import {
  SIGNAL_LABEL,
  useOperation,
  useOperationSessions,
} from "@/hooks/use-operations";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

export default function OperationPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const { operationId } = useParams<{ operationId: string }>();
  const op = useOperation(workspaceId, operationId);
  const sessions = useOperationSessions(workspaceId, operationId);
  const ips = new Map(sessions.items.map((s) => [s.id, s.src_ips.join(", ")]));
  const sessionHref = (id: string) =>
    `/workspaces/${workspaceId}/sessions/${id}`;
  const short = (id: string) => ips.get(id) || id.slice(0, 8);

  if (op.isError)
    return (
      <PageBody>
        <ErrorState error={op.error} onRetry={() => op.refetch()} />
      </PageBody>
    );
  const o = op.data;
  return (
    <PageBody wide>
      <Link
        href={`/workspaces/${workspaceId}/operations`}
        className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
      >
        <ArrowLeftIcon className="size-3" /> Operations
      </Link>
      {!o ? (
        <Skeleton className="h-24 w-full" />
      ) : (
        <>
          <PageHeader
            title={o.label}
            description={`${o.session_count} sessions from ${o.src_ips.length} address(es), ${new Date(o.first_seen_at).toLocaleString()} to ${new Date(o.last_seen_at).toLocaleString()}.`}
          />
          <div className="flex flex-wrap gap-1">
            {o.techniques.map((t) => (
              <Badge
                key={t}
                variant="outline"
                className="font-mono text-[10px]"
              >
                {t}
              </Badge>
            ))}
          </div>
          <section className="max-w-2xl space-y-2">
            <h2 className="text-sm font-medium">Patient zero</h2>
            <PatientZeroPanel
              workspaceId={workspaceId}
              operationId={operationId}
            />
          </section>
          <h2 className="text-sm font-medium">Why these sessions are linked</h2>
          <DataTable
            data={o.evidence}
            columns={[
              {
                header: "Sessions",
                id: "pair",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    <Link
                      className="hover:underline"
                      href={sessionHref(row.original.a)}
                    >
                      {short(row.original.a)}
                    </Link>
                    {" ↔ "}
                    <Link
                      className="hover:underline"
                      href={sessionHref(row.original.b)}
                    >
                      {short(row.original.b)}
                    </Link>
                  </span>
                ),
              },
              {
                header: "Signals",
                id: "signals",
                cell: ({ row }) => (
                  <div className="flex flex-wrap gap-1">
                    {row.original.signals.map((s) => (
                      <Badge
                        key={s}
                        variant="secondary"
                        className="text-[10px]"
                      >
                        {SIGNAL_LABEL[s]}
                      </Badge>
                    ))}
                  </div>
                ),
              },
              {
                header: "Strength",
                id: "score",
                cell: ({ row }) => (
                  <span className="font-mono text-xs">
                    {row.original.score.toFixed(1)}
                  </span>
                ),
              },
            ]}
          />
        </>
      )}
      <h2 className="text-sm font-medium">Sessions</h2>
      <DataTable
        data={sessions.items}
        onRowClick={(s) => router.push(sessionHref(s.id))}
        footer={
          <LoadMore
            hasNextPage={sessions.hasNextPage}
            isFetchingNextPage={sessions.isFetchingNextPage}
            fetchNextPage={() => sessions.fetchNextPage()}
          />
        }
        columns={[
          {
            header: "Actor",
            id: "actor",
            cell: ({ row }) => (
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <ClassificationBadge
                    value={row.original.classification}
                    showIcon
                  />
                  <IntentBadge value={row.original.intent} />
                </div>
                <p className="font-mono text-xs text-muted-foreground">
                  {row.original.src_ips.join(", ")}
                </p>
              </div>
            ),
          },
          {
            header: "Malicious",
            id: "malicious",
            cell: ({ row }) => (
              <ScoreBar score={row.original.scores.malicious} />
            ),
          },
          {
            header: "Events",
            id: "events",
            cell: ({ row }) => (
              <span className="font-mono text-xs">
                {row.original.event_count}
              </span>
            ),
          },
          {
            header: "First seen",
            id: "first",
            cell: ({ row }) => (
              <RelativeTime value={row.original.first_seen_at} />
            ),
          },
        ]}
      />
    </PageBody>
  );
}
