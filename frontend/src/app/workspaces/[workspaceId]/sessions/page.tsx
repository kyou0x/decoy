// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ActivityIcon, SearchIcon } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import type { Classification, IntentStage } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { IntentBadge } from "@/components/sessions/intent-badge";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useSessions } from "@/hooks/use-sessions";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

const ALL = "all";

export default function SessionsPage() {
  const workspaceId = useWorkspaceId();
  const router = useRouter();
  const [classification, setClassification] = useState<string>(ALL);
  const [intent, setIntent] = useState<string>(ALL);
  const [minScore, setMinScore] = useState<string>(ALL);
  const [search, setSearch] = useState("");
  const sessions = useSessions(workspaceId, {
    classification:
      classification === ALL ? undefined : (classification as Classification),
    intent: intent === ALL ? undefined : (intent as IntentStage),
    minScore: minScore === ALL ? undefined : Number(minScore),
  });

  const { items: data, isLoading } = sessions;
  const rows = useMemo(
    () =>
      data.filter(
        (s) =>
          !search ||
          s.src_ips.some((ip) => ip.includes(search)) ||
          s.actor_key.includes(search),
      ),
    [data, search],
  );

  return (
    <PageBody wide>
      <PageHeader
        title="Sessions"
        description="Actors grouped from decoy interactions."
      />
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-64">
          <SearchIcon className="absolute top-2 left-2.5 size-4 text-muted-foreground" />
          <Input
            className="pl-8"
            placeholder="Search by IP or actor"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <Select value={classification} onValueChange={setClassification}>
          <SelectTrigger className="w-36">
            <SelectValue placeholder="Classification" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>All classes</SelectItem>
            <SelectItem value="ai_agent">AI agent</SelectItem>
            <SelectItem value="script">Script</SelectItem>
            <SelectItem value="human">Human</SelectItem>
            <SelectItem value="unknown">Unknown</SelectItem>
            <SelectItem value="background_noise">Background noise</SelectItem>
          </SelectContent>
        </Select>
        <Select value={intent} onValueChange={setIntent}>
          <SelectTrigger className="w-32">
            <SelectValue placeholder="Intent" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any intent</SelectItem>
            <SelectItem value="recon">Recon</SelectItem>
            <SelectItem value="access">Access</SelectItem>
            <SelectItem value="abuse">Abuse</SelectItem>
          </SelectContent>
        </Select>
        <Select value={minScore} onValueChange={setMinScore}>
          <SelectTrigger className="w-40">
            <SelectValue placeholder="Min malicious" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>Any malicious score</SelectItem>
            <SelectItem value="35">Malicious 35+</SelectItem>
            <SelectItem value="65">Malicious 65+</SelectItem>
            <SelectItem value="85">Malicious 85+</SelectItem>
          </SelectContent>
        </Select>
        {classification !== ALL ? (
          <Badge variant="secondary">{classification.replace("_", " ")}</Badge>
        ) : null}
      </div>
      {sessions.isError ? (
        <ErrorState error={sessions.error} onRetry={() => sessions.refetch()} />
      ) : null}
      {isLoading ? <TableSkeleton /> : null}
      {!isLoading && !sessions.isError ? (
        <DataTable
          data={rows}
          footer={
            <LoadMore
              hasNextPage={sessions.hasNextPage}
              isFetchingNextPage={sessions.isFetchingNextPage}
              fetchNextPage={() => sessions.fetchNextPage()}
            />
          }
          sortAccessors={{
            malicious: (s) => s.scores.malicious ?? null,
            automation: (s) => s.scores.automation ?? null,
            ai: (s) => s.scores.ai_agent ?? null,
            events: (s) => s.event_count,
            status: (s) => s.status,
            seen: (s) => s.last_seen_at,
          }}
          onRowClick={(s) =>
            router.push(`/workspaces/${workspaceId}/sessions/${s.id}`)
          }
          empty={
            <EmptyState
              icon={ActivityIcon}
              title="No sessions yet"
              description="Sessions appear once a decoy is touched."
              action={
                <Link
                  className="text-sm text-primary hover:underline"
                  href={`/workspaces/${workspaceId}/decoys`}
                >
                  Create a decoy
                </Link>
              }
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
              header: "Automation",
              id: "automation",
              cell: ({ row }) => (
                <ScoreBar score={row.original.scores.automation} />
              ),
            },
            {
              header: "AI agent",
              id: "ai",
              cell: ({ row }) => (
                <ScoreBar score={row.original.scores.ai_agent} />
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
              header: "Status",
              id: "status",
              cell: ({ row }) => (
                <Badge
                  variant={
                    row.original.status === "active" ? "default" : "secondary"
                  }
                >
                  {row.original.status}
                </Badge>
              ),
            },
            {
              header: "Last seen",
              id: "seen",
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
