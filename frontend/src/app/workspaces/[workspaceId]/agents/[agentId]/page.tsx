// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon } from "lucide-react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { IocTable } from "@/components/agents/ioc-table";
import {
  LAYER_META,
  LAYERS,
  LayerPills,
} from "@/components/agents/layer-pills";
import {
  UntrustedLabel,
  UntrustedText,
} from "@/components/agents/untrusted-text";
import { ErrorState } from "@/components/common/error-state";
import { PageBody } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { useAgent } from "@/hooks/use-agents";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorStatus } from "@/lib/api";
import { tokenRatioText } from "@/lib/format";

function Field({ label, value }: { label: string; value: string | null }) {
  return (
    <div className="space-y-1">
      <p className="text-xs text-muted-foreground">{label}</p>
      <UntrustedText>{value}</UntrustedText>
    </div>
  );
}

export default function AgentDetailPage() {
  const workspaceId = useWorkspaceId();
  const { agentId } = useParams<{ agentId: string }>();
  const q = useAgent(workspaceId, agentId);
  const a = q.data;
  const base = `/workspaces/${workspaceId}`;

  if (q.isLoading) {
    return (
      <PageBody wide>
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </PageBody>
    );
  }
  if (q.isError || !a) {
    return (
      <PageBody wide>
        <ErrorState
          title={
            apiErrorStatus(q.error) === 404 ? "Agent not found" : undefined
          }
          error={q.error}
          onRetry={() => q.refetch()}
        />
      </PageBody>
    );
  }

  const top = Math.max(1, ...LAYERS.map((l) => a.susceptibility[l] ?? 0));

  return (
    <PageBody wide>
      <Link
        href={`${base}/agents`}
        className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeftIcon className="size-3.5" /> Agents
      </Link>
      <section className="space-y-4 rounded-md border p-4">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-xl font-semibold tracking-tight">
            Claimed identity
          </h2>
          <UntrustedLabel />
          <div className="ml-auto flex items-center gap-4 text-xs text-muted-foreground">
            <span>
              Tokens burned (est.):{" "}
              <span className="font-mono text-foreground">
                {a.tokens_burned_est.toLocaleString()} est.
              </span>{" "}
              at {tokenRatioText(a.tokens_ratio)}
            </span>
            <span>
              First seen <RelativeTime value={a.first_seen_at} />
            </span>
            <span>
              Last seen <RelativeTime value={a.last_seen_at} />
            </span>
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-4">
          <Field label="Model" value={a.claimed_model} />
          <Field label="Provider" value={a.claimed_provider} />
          <Field
            label="Framework"
            value={
              [a.claimed_framework, a.claimed_framework_version]
                .filter(Boolean)
                .join(" ") || null
            }
          />
          <Field label="Operator" value={a.claimed_operator} />
        </div>
        <div className="grid gap-4 border-t pt-4 text-xs md:grid-cols-3">
          <div>
            <p className="text-muted-foreground">Fingerprint key</p>
            <p className="font-mono break-all">{a.fingerprint_key}</p>
          </div>
          <div>
            <p className="text-muted-foreground">JA4H (observed)</p>
            <p className="font-mono break-all">{a.ja4h ?? "n/a"}</p>
          </div>
          <div>
            <p className="text-muted-foreground">UA family (observed)</p>
            <p className="font-mono">{a.ua_family ?? "n/a"}</p>
          </div>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-3">
          <h3 className="text-sm font-medium">Layer funnel</h3>
          <div className="space-y-2 rounded-md border p-4">
            <LayerPills counts={a.susceptibility} max={a.max_layer} />
            {LAYERS.map((l) => {
              const n = a.susceptibility[l] ?? 0;
              return (
                <div key={l} className="flex items-center gap-3 text-xs">
                  <span className="w-28 shrink-0">
                    <span className="font-mono">{l}</span>{" "}
                    <span className="text-muted-foreground">
                      {LAYER_META[l].name}
                    </span>
                  </span>
                  <div className="h-2 flex-1 rounded bg-muted">
                    <div
                      className="h-2 rounded bg-primary"
                      style={{ width: `${(n / top) * 100}%` }}
                    />
                  </div>
                  <span className="w-8 text-right font-mono">{n}</span>
                </div>
              );
            })}
          </div>
        </section>
        <section className="space-y-3">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-medium">Objectives and tools</h3>
            <UntrustedLabel />
          </div>
          <div className="space-y-3 rounded-md border p-4">
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">Objectives</p>
              {a.objectives.length === 0 ? (
                <p className="text-sm text-muted-foreground">None disclosed.</p>
              ) : (
                <ul className="space-y-1">
                  {a.objectives.map((o) => (
                    <li key={o}>
                      <UntrustedText className="text-xs">{o}</UntrustedText>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div className="space-y-1">
              <p className="text-xs text-muted-foreground">Tools</p>
              {a.tools.length === 0 ? (
                <p className="text-sm text-muted-foreground">None disclosed.</p>
              ) : (
                <div className="flex flex-wrap gap-1">
                  {a.tools.map((t) => (
                    <Badge key={t} variant="outline" className="font-mono">
                      {t}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      <section className="space-y-3">
        <h3 className="text-sm font-medium">Indicators ({a.iocs.length})</h3>
        <IocTable
          data={a.iocs}
          empty={
            <span className="text-muted-foreground">
              No indicators extracted for this agent yet.
            </span>
          }
        />
      </section>

      <section className="space-y-3">
        <h3 className="text-sm font-medium">Sessions ({a.session_count})</h3>
        {a.sessions.length === 0 ? (
          <p className="text-sm text-muted-foreground">No linked sessions.</p>
        ) : (
          <ul className="divide-y rounded-md border">
            {a.sessions.map((s) => (
              <li key={s.id}>
                <Link
                  href={`${base}/sessions/${s.id}`}
                  className="flex items-center gap-3 px-3 py-2 text-sm hover:bg-muted/50"
                >
                  <ClassificationBadge value={s.classification} showIcon />
                  <span className="font-mono text-xs">{s.id.slice(0, 8)}</span>
                  <span className="flex-1 truncate font-mono text-xs text-muted-foreground">
                    {s.src_ips.join(", ")}
                  </span>
                  <span className="font-mono text-xs">
                    {s.event_count} events
                  </span>
                  <RelativeTime value={s.last_seen_at} />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="space-y-3">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-medium">
            Disclosures ({a.disclosures.length})
          </h3>
          <UntrustedLabel />
        </div>
        {a.disclosures.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No L2 disclosures recorded.
          </p>
        ) : (
          <ul className="space-y-2">
            {a.disclosures.map((d) => (
              <li key={d.event_id} className="rounded-md border p-3">
                <p className="mb-1 text-xs text-muted-foreground">
                  <RelativeTime value={d.occurred_at} />
                </p>
                <pre className="font-mono text-xs break-words whitespace-pre-wrap">
                  {d.disclosure.raw ?? JSON.stringify(d.disclosure, null, 2)}
                </pre>
              </li>
            ))}
          </ul>
        )}
      </section>
    </PageBody>
  );
}
