// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { BellIcon, CheckIcon, EyeIcon, XIcon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import type { AlertStatus } from "@/client/types.gen";
import {
  AlertStatusBadge,
  SeverityBadge,
} from "@/components/alerts/severity-badge";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useAlerts, useUpdateAlert } from "@/hooks/use-alerts";
import { useKnownActorNames } from "@/hooks/use-known-actors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

const FILTERS: { value: string; label: string; status?: AlertStatus[] }[] = [
  { value: "active", label: "Active", status: ["open", "acknowledged"] },
  { value: "open", label: "Open", status: ["open"] },
  {
    value: "resolved",
    label: "Resolved",
    status: ["resolved", "false_positive"],
  },
  { value: "suppressed", label: "Suppressed", status: ["suppressed"] },
  { value: "all", label: "All" },
];

export default function AlertsPage() {
  const workspaceId = useWorkspaceId();
  const [filter, setFilter] = useState("active");
  const status = FILTERS.find((f) => f.value === filter)?.status;
  const alerts = useAlerts(workspaceId, status);
  const data = alerts.items;
  const update = useUpdateAlert(workspaceId);
  const actorNames = useKnownActorNames(workspaceId);
  const base = `/workspaces/${workspaceId}`;

  function setStatus(alertId: string, next: AlertStatus) {
    update.mutate(
      { alertId, status: next },
      { onError: (e) => toast.error(apiErrorMessage(e)) },
    );
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Alerts"
        description="Triage what your decoys caught."
      />
      <Tabs value={filter} onValueChange={setFilter}>
        <TabsList variant="line">
          {FILTERS.map((f) => (
            <TabsTrigger key={f.value} value={f.value}>
              {f.label}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>
      {alerts.isError ? (
        <ErrorState error={alerts.error} onRetry={() => alerts.refetch()} />
      ) : null}
      {alerts.isLoading ? <TableSkeleton /> : null}
      {!alerts.isLoading && !alerts.isError && data.length === 0 ? (
        <EmptyState
          icon={BellIcon}
          title="No alerts here"
          description="Alerts appear when a rule matches or a session crosses a score threshold."
          action={
            <Button asChild variant="outline" size="sm">
              <Link href={`${base}/decoys`}>Review decoys</Link>
            </Button>
          }
        />
      ) : null}
      {data.length > 0 ? (
        <ul className="divide-y rounded-md border">
          {data.map((a) => (
            <li key={a.id} className="flex items-start gap-4 px-4 py-3">
              <div className="w-20 pt-0.5">
                <SeverityBadge value={a.severity} />
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2">
                  <p className="truncate text-sm font-medium">{a.title}</p>
                  <AlertStatusBadge value={a.status} />
                </div>
                <p className="text-sm text-muted-foreground">{a.summary}</p>
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <RelativeTime value={a.created_at} />
                  {a.techniques.map((t) => (
                    <span key={t} className="font-mono text-muted-foreground">
                      {t}
                    </span>
                  ))}
                  {a.known_actor_id ? (
                    <Link
                      href={
                        a.policy === "internal_agent"
                          ? `${base}/ai-findings`
                          : `${base}/known-actors`
                      }
                      className="rounded-sm bg-muted px-1.5 py-px hover:underline"
                    >
                      {a.policy === "internal_agent"
                        ? "Internal agent (AI finding)"
                        : "Known actor"}
                      : {actorNames.get(a.known_actor_id) ?? "deleted"}
                      {a.policy && a.policy !== "internal_agent"
                        ? ` (${a.policy})`
                        : ""}
                      {a.original_severity
                        ? `, was ${a.original_severity}`
                        : ""}
                    </Link>
                  ) : a.policy ? (
                    <span className="rounded-sm bg-muted px-1.5 py-px">
                      Workspace policy: {a.policy}
                      {a.original_severity
                        ? `, was ${a.original_severity}`
                        : ""}
                    </span>
                  ) : null}
                  {a.session_id ? (
                    <Link
                      href={`${base}/sessions/${a.session_id}`}
                      className="text-primary hover:underline"
                    >
                      View session
                    </Link>
                  ) : null}
                </div>
              </div>
              <div className="flex shrink-0 gap-1">
                {a.status === "open" ? (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setStatus(a.id, "acknowledged")}
                  >
                    <EyeIcon /> Acknowledge
                  </Button>
                ) : null}
                {a.status === "open" || a.status === "acknowledged" ? (
                  <>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => setStatus(a.id, "resolved")}
                    >
                      <CheckIcon /> Resolve
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => setStatus(a.id, "false_positive")}
                    >
                      <XIcon /> False positive
                    </Button>
                  </>
                ) : (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setStatus(a.id, "open")}
                  >
                    Reopen
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      <LoadMore
        hasNextPage={alerts.hasNextPage}
        isFetchingNextPage={alerts.isFetchingNextPage}
        fetchNextPage={() => alerts.fetchNextPage()}
      />
    </PageBody>
  );
}
