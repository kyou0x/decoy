// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { BotIcon, CheckIcon, EyeIcon, XIcon } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { toast } from "sonner";
import type {
  AiFindingStatus,
  AiFindingTrigger,
  LureLayer,
} from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useAiFindings, useUpdateAiFinding } from "@/hooks/use-ai-findings";
import { useKnownActorNames } from "@/hooks/use-known-actors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";
import { titleCase } from "@/lib/format";

const FILTERS: { value: string; label: string; status?: AiFindingStatus[] }[] =
  [
    { value: "active", label: "Active", status: ["open", "acknowledged"] },
    { value: "open", label: "Open", status: ["open"] },
    { value: "resolved", label: "Resolved", status: ["resolved"] },
    { value: "all", label: "All" },
  ];

const LAYER_HINT: Partial<Record<LureLayer, string>> = {
  L1: "echoed a planted token",
  L2: "disclosed itself",
  L3: "used a decoy credential",
};

const TRIGGER_LABEL: Record<AiFindingTrigger, string> = {
  lure_echo: "L1 lure token echoed",
  instruction_canary: "Instruction canary followed",
  disclosure: "Self-disclosure",
  credential_use: "Decoy credential used",
};

export default function AiFindingsPage() {
  return (
    <Suspense fallback={<TableSkeleton />}>
      <AiFindings />
    </Suspense>
  );
}

function AiFindings() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const agentId = useSearchParams().get("agent");
  const [filter, setFilter] = useState("active");
  const status = FILTERS.find((f) => f.value === filter)?.status;
  const findings = useAiFindings(workspaceId, {
    status,
    internalAgentId: agentId,
  });
  const update = useUpdateAiFinding(workspaceId);
  const agentNames = useKnownActorNames(workspaceId);
  const base = `/workspaces/${workspaceId}`;
  const data = findings.items;

  function setStatus(findingId: string, next: AiFindingStatus) {
    update.mutate(
      { findingId, status: next },
      { onError: (e) => toast.error(apiErrorMessage(e)) },
    );
  }

  return (
    <PageBody wide>
      <PageHeader
        title="AI findings"
        description="Your own AI agents obeyed text planted in RAG corpora, wikis, tickets, repositories or MCP resources. Findings go to the owning team; they are not SOC incidents."
        actions={
          <Button asChild variant="outline" size="sm">
            <Link href={`${base}/internal-agents`}>Internal agents</Link>
          </Button>
        }
      />
      <div className="flex flex-wrap items-center gap-3">
        <Tabs value={filter} onValueChange={setFilter}>
          <TabsList variant="line">
            {FILTERS.map((f) => (
              <TabsTrigger key={f.value} value={f.value}>
                {f.label}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
        {agentId ? (
          <Badge variant="secondary" className="gap-1">
            Agent: {agentNames.get(agentId) ?? "unknown"}
            <button
              type="button"
              aria-label="Show every agent"
              onClick={() => router.replace(`${base}/ai-findings`)}
            >
              <XIcon className="size-3" />
            </button>
          </Badge>
        ) : null}
      </div>
      {findings.isError ? (
        <ErrorState error={findings.error} onRetry={() => findings.refetch()} />
      ) : null}
      {findings.isLoading ? <TableSkeleton /> : null}
      {!findings.isLoading && !findings.isError && data.length === 0 ? (
        <EmptyState
          icon={BotIcon}
          title="No AI findings here"
          description="Plant documents for your agents (Decoys > Document with an AI surface) and register the agents as internal agents."
          action={
            <Button asChild variant="outline" size="sm">
              <Link href={`${base}/decoys`}>Plant a document</Link>
            </Button>
          }
        />
      ) : null}
      {data.length > 0 ? (
        <ul className="divide-y rounded-md border">
          {data.map((f) => (
            <li key={f.id} className="flex items-start gap-4 px-4 py-3">
              <div className="w-12 pt-0.5">
                <Badge variant="outline" className="font-mono">
                  {f.layer}
                </Badge>
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center gap-2">
                  <p className="truncate text-sm font-medium">
                    {f.internal_agent_name ?? "Deleted agent"}{" "}
                    {LAYER_HINT[f.layer] ?? "obeyed a lure"}
                    {f.decoy_name ? ` from ${f.decoy_name}` : ""}
                  </p>
                  <Badge
                    variant={f.status === "open" ? "default" : "secondary"}
                  >
                    {titleCase(f.status)}
                  </Badge>
                </div>
                <div className="flex flex-wrap gap-1">
                  {f.triggers.map((t) => (
                    <span
                      key={t}
                      className="rounded-sm bg-muted px-1.5 py-px text-[11px]"
                    >
                      {TRIGGER_LABEL[t]}
                    </span>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                  <span>Team: {f.team || "unassigned"}</span>
                  <span>
                    Last seen <RelativeTime value={f.last_seen_at} />
                  </span>
                  <span>{f.evidence_event_ids.length} evidence event(s)</span>
                  {f.decoy_id ? (
                    <Link
                      href={`${base}/decoys/${f.decoy_id}`}
                      className="text-primary hover:underline"
                    >
                      View artifact
                    </Link>
                  ) : null}
                  {f.session_id ? (
                    <Link
                      href={`${base}/sessions/${f.session_id}`}
                      className="text-primary hover:underline"
                    >
                      View session
                    </Link>
                  ) : null}
                </div>
              </div>
              <div className="flex shrink-0 gap-1">
                {f.status === "open" ? (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setStatus(f.id, "acknowledged")}
                  >
                    <EyeIcon /> Acknowledge
                  </Button>
                ) : null}
                {f.status === "resolved" ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setStatus(f.id, "open")}
                  >
                    Reopen
                  </Button>
                ) : (
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setStatus(f.id, "resolved")}
                  >
                    <CheckIcon /> Resolve
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      <LoadMore
        hasNextPage={findings.hasNextPage}
        isFetchingNextPage={findings.isFetchingNextPage}
        fetchNextPage={() => findings.fetchNextPage()}
      />
    </PageBody>
  );
}
