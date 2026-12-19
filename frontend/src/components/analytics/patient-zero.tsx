// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { CrosshairIcon } from "lucide-react";
import Link from "next/link";
import { toast } from "sonner";
import { RelativeTime } from "@/components/common/relative-time";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  INDICATOR_LABEL,
  useCreateHunt,
  usePatientZero,
} from "@/hooks/use-analytics";
import { apiErrorMessage } from "@/lib/api";

const MAX_ROWS = 5;

/**
 * Patient zero of a session (with a "Hunt now" action) or of an operation: the
 * earliest internal hosts the retro-hunts found in telemetry.
 */
export function PatientZeroPanel({
  workspaceId,
  sessionId,
  operationId,
}: {
  workspaceId: string;
  sessionId?: string;
  operationId?: string;
}) {
  const subject = sessionId
    ? { sessionId }
    : { operationId: operationId ?? "" };
  const pz = usePatientZero(workspaceId, subject);
  const hunt = useCreateHunt(workspaceId);
  const huntHref = (id: string) => `/workspaces/${workspaceId}/hunts/${id}`;

  if (pz.isLoading) return <Skeleton className="h-16 w-full" />;
  if (pz.isError)
    return (
      <p className="text-xs text-muted-foreground">
        {apiErrorMessage(pz.error)}
      </p>
    );
  const data = pz.data;
  if (!data) return null;
  if (data.status === "disabled")
    return (
      <p className="text-xs text-muted-foreground">
        The analytics plane is off: set DECOY__CLICKHOUSE_URL to search network
        telemetry for the first internal host (docs/analytics.md).
      </p>
    );

  const candidates = data.candidates ?? [];
  const hunts = data.hunts ?? [];
  const first = candidates[0];
  const lastHunt = hunts.at(-1);
  return (
    <div className="space-y-2 text-xs">
      {first ? (
        <div className="rounded-md border border-primary/40 bg-primary/5 p-2.5">
          <div className="flex items-center gap-2">
            <CrosshairIcon className="size-3.5 text-primary" />
            <span className="font-mono text-[13px] font-medium">
              {first.host}
            </span>
            {first.hostname && first.hostname !== first.host ? (
              <span className="text-muted-foreground">{first.hostname}</span>
            ) : null}
          </div>
          <div className="mt-1 text-muted-foreground">
            First matching telemetry{" "}
            {new Date(first.first_seen_at).toLocaleString()} (
            <RelativeTime value={first.first_seen_at} />)
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {first.indicator_kinds.map((k) => (
              <Badge key={k} variant="secondary" className="text-[10px]">
                {INDICATOR_LABEL[k]}
              </Badge>
            ))}
          </div>
        </div>
      ) : (
        <p className="text-muted-foreground">
          {data.status === "pending"
            ? "Retro-hunt in progress: searching the lookback window for internal hosts that met this attacker or resolved the decoy's names."
            : "No internal host matched the indicators in the lookback window."}
        </p>
      )}
      {candidates.length > 1 ? (
        <table className="w-full text-[11px]">
          <thead className="text-muted-foreground">
            <tr className="text-left">
              <th className="py-1 font-normal">#</th>
              <th className="py-1 font-normal">Host</th>
              <th className="py-1 font-normal">First seen</th>
              <th className="py-1 font-normal">Matched</th>
            </tr>
          </thead>
          <tbody>
            {candidates.slice(0, MAX_ROWS).map((c, i) => (
              <tr key={c.host} className="border-t border-border/60">
                <td className="py-1 font-mono">{i + 1}</td>
                <td className="py-1 font-mono">
                  <Link
                    className="hover:underline"
                    href={huntHref(c.hunt_ids[0])}
                  >
                    {c.host}
                  </Link>
                </td>
                <td className="py-1">
                  <RelativeTime value={c.first_seen_at} />
                </td>
                <td className="py-1">
                  {c.indicator_kinds.map((k) => INDICATOR_LABEL[k]).join(", ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      <div className="flex items-center gap-2">
        {lastHunt ? (
          <Link
            className="text-muted-foreground hover:text-foreground hover:underline"
            href={huntHref(lastHunt.id)}
          >
            {hunts.length > 1
              ? `${hunts.length} hunts`
              : `Hunt ${lastHunt.status}`}
            {lastHunt.truncated ? " (truncated)" : ""}
          </Link>
        ) : null}
        {sessionId ? (
          <Button
            size="sm"
            variant="outline"
            className="ml-auto h-6 px-2 text-[11px]"
            disabled={hunt.isPending}
            onClick={() =>
              hunt.mutate(sessionId, {
                onSuccess: () => toast.success("Retro-hunt queued"),
                onError: (e) => toast.error(apiErrorMessage(e)),
              })
            }
          >
            Hunt now
          </Button>
        ) : null}
      </div>
    </div>
  );
}
