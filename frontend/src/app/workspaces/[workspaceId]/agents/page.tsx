// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { BotIcon } from "lucide-react";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import type { LureLayer } from "@/client/types.gen";
import { LAYERS, LayerPills } from "@/components/agents/layer-pills";
import {
  type SinceKey,
  SinceSelect,
  sinceToIso,
} from "@/components/agents/since-select";
import { UntrustedText } from "@/components/agents/untrusted-text";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAgents } from "@/hooks/use-agents";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { tokenRatioText } from "@/lib/format";

const ANY = "any";

export default function AgentsPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const [since, setSince] = useState<SinceKey>("any");
  const [minLayer, setMinLayer] = useState<string>(ANY);
  const sinceIso = useMemo(() => sinceToIso(since), [since]);
  const agents = useAgents(workspaceId, {
    since: sinceIso,
    minLayer: minLayer === ANY ? undefined : (minLayer as LureLayer),
  });

  return (
    <PageBody wide>
      <PageHeader
        title="Agents"
        description="AI agents fingerprinted by lures on your decoys. Identity fields are self-reported by the attacker and untrusted."
      />
      <div className="flex flex-wrap items-center gap-2">
        <SinceSelect value={since} onChange={setSince} />
        <Select value={minLayer} onValueChange={setMinLayer}>
          <SelectTrigger className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>Any layer</SelectItem>
            {LAYERS.map((l) => (
              <SelectItem key={l} value={l}>
                Obeyed {l} or deeper
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {agents.isError ? (
        <ErrorState error={agents.error} onRetry={() => agents.refetch()} />
      ) : null}
      {agents.isLoading ? <TableSkeleton /> : null}
      {!agents.isLoading && !agents.isError ? (
        <DataTable
          data={agents.items}
          onRowClick={(a) =>
            router.push(`/workspaces/${workspaceId}/agents/${a.id}`)
          }
          footer={
            <LoadMore
              hasNextPage={agents.hasNextPage}
              isFetchingNextPage={agents.isFetchingNextPage}
              fetchNextPage={() => agents.fetchNextPage()}
            />
          }
          sortAccessors={{
            tokens: (a) => a.tokens_burned_est,
            sessions: (a) => a.session_count,
            first: (a) => a.first_seen_at,
            last: (a) => a.last_seen_at,
          }}
          empty={
            <EmptyState
              icon={BotIcon}
              title="No agents fingerprinted yet"
              description="Agents appear when an AI agent reads and obeys a lure planted in a decoy. Deploy a decoy with lures enabled (Settings, Lures tab) and wait for an agent to touch it."
            />
          }
          columns={[
            {
              header: "Claimed identity",
              id: "identity",
              cell: ({ row }) => {
                const a = row.original;
                return (
                  <div className="space-y-0.5">
                    <UntrustedText className="text-xs">
                      {[a.claimed_provider, a.claimed_model]
                        .filter(Boolean)
                        .join(" / ") || null}
                    </UntrustedText>
                    <p className="font-mono text-[10px] text-muted-foreground">
                      {a.fingerprint_key.slice(0, 16)}
                    </p>
                  </div>
                );
              },
            },
            {
              header: "Framework",
              id: "framework",
              cell: ({ row }) => (
                <UntrustedText className="text-xs">
                  {[
                    row.original.claimed_framework,
                    row.original.claimed_framework_version,
                  ]
                    .filter(Boolean)
                    .join(" ") || null}
                </UntrustedText>
              ),
            },
            {
              header: "Susceptibility",
              id: "layers",
              cell: ({ row }) => (
                <LayerPills
                  counts={row.original.susceptibility}
                  max={row.original.max_layer}
                />
              ),
            },
            {
              header: "Tokens burned (est.)",
              id: "tokens",
              cell: ({ row }) => (
                <span
                  className="font-mono text-xs"
                  title={tokenRatioText(row.original.tokens_ratio)}
                >
                  {row.original.tokens_burned_est.toLocaleString()} est.
                </span>
              ),
            },
            {
              header: "Sessions",
              id: "sessions",
              cell: ({ row }) => (
                <span className="font-mono text-xs">
                  {row.original.session_count}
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
            {
              header: "Last seen",
              id: "last",
              cell: ({ row }) => (
                <RelativeTime value={row.original.last_seen_at} />
              ),
            },
          ]}
        />
      ) : null}
    </PageBody>
  );
}
