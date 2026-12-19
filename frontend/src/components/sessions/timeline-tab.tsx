// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ActivityIcon, FlagIcon, KeyRoundIcon } from "lucide-react";
import type { EventRead } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { Badge } from "@/components/ui/badge";

export function eventSummary(e: EventRead): string {
  const r = e.request;
  if (r.http)
    return `${r.http.method ?? ""} ${r.http.host ?? ""}${r.http.path ?? ""}${r.http.query ? `?${r.http.query}` : ""}`.trim();
  if (r.ssh)
    return (
      r.ssh.command ??
      (r.ssh.username ? `login as ${r.ssh.username}` : e.action)
    );
  if (r.mcp)
    return [r.mcp.method, r.mcp.tool].filter(Boolean).join(" ") || e.action;
  if (r.aws) return `${r.aws.service ?? ""}:${r.aws.operation ?? ""}`;
  if (r.db) return `${r.db.username ?? ""}@${r.db.database ?? ""}`;
  if (r.dns)
    return `${r.dns.qtype ?? ""} ${r.dns.qname ?? ""} → ${r.dns.rcode ?? ""}`.trim();
  return e.action;
}

/** Resolver and client subnet of a DNS query (the source address is the resolver). */
function dnsDetail(e: EventRead): string | null {
  const dns = e.request.dns;
  if (!dns) return null;
  const parts = [`resolver ${dns.resolver_ip || e.src_ip}`];
  if (dns.ecs) parts.push(`client subnet ${dns.ecs}`);
  if (dns.labels?.length) parts.push(`${dns.labels.length} label(s)`);
  return parts.join(" · ");
}

export function TimelineTab({
  events,
  loading,
  error,
  onRetry,
  hasNextPage,
  isFetchingNextPage,
  fetchNextPage,
}: {
  events: EventRead[];
  loading: boolean;
  error: unknown;
  onRetry: () => void;
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  fetchNextPage: () => void;
}) {
  if (loading) return <TableSkeleton />;
  if (error) return <ErrorState error={error} onRetry={onRetry} />;
  if (events.length === 0) {
    return (
      <EmptyState
        icon={ActivityIcon}
        title="No events recorded"
        description="Events for this session will show here as they arrive."
      />
    );
  }
  const t0 = new Date(events[0].occurred_at).getTime();
  return (
    <div className="space-y-3">
      <ol className="relative space-y-0 border-l pl-6">
        {events.map((e) => {
          const dt = Math.round(
            (new Date(e.occurred_at).getTime() - t0) / 1000,
          );
          return (
            <li key={e.id} className="relative pb-5">
              <span
                className="absolute top-1.5 -left-[29px] size-2.5 rounded-full border bg-background"
                style={
                  e.instruction_canary_hit
                    ? { backgroundColor: "var(--cls-agent)" }
                    : e.canary_hit
                      ? { backgroundColor: "var(--sev-critical)" }
                      : undefined
                }
              />
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-mono text-xs text-muted-foreground">
                  +{dt}s
                </span>
                <Badge variant="outline" className="font-mono">
                  {e.action}
                </Badge>
                <span className="font-mono text-xs">{eventSummary(e)}</span>
                {e.response_code !== null ? (
                  <span className="font-mono text-xs text-muted-foreground">
                    {e.response_code}
                  </span>
                ) : null}
                {e.canary_hit ? (
                  <span className="inline-flex items-center gap-1 text-xs text-sev-critical">
                    <FlagIcon className="size-3" /> canary hit
                  </span>
                ) : null}
                {e.instruction_canary_hit ? (
                  <span className="inline-flex items-center gap-1 text-xs text-[var(--cls-agent)]">
                    <KeyRoundIcon className="size-3" /> instruction canary
                    followed
                  </span>
                ) : null}
              </div>
              <p className="mt-0.5 flex gap-3 text-xs text-muted-foreground">
                <span className="font-mono">{dnsDetail(e) ?? e.src_ip}</span>
                {e.user_agent ? (
                  <span className="truncate font-mono">{e.user_agent}</span>
                ) : null}
                <RelativeTime value={e.occurred_at} />
              </p>
            </li>
          );
        })}
      </ol>
      <LoadMore
        hasNextPage={hasNextPage}
        isFetchingNextPage={isFetchingNextPage}
        fetchNextPage={fetchNextPage}
      />
    </div>
  );
}
