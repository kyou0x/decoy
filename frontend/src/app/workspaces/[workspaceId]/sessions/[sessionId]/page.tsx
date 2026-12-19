"use client";

import { useParams } from "next/navigation";
import { useMemo } from "react";
import type { EventRead, Severity } from "@/client/types.gen";
import { ErrorState } from "@/components/common/error-state";
import { PageBody } from "@/components/common/page-header";
import { InvestigationView } from "@/components/investigation/investigation-view";
import type {
  InvestigationData,
  TimelineItem,
} from "@/components/investigation/types";
import { eventSummary } from "@/components/sessions/timeline-tab";
import { Skeleton } from "@/components/ui/skeleton";
import { useKnownActorNames } from "@/hooks/use-known-actors";
import { operationLabel } from "@/hooks/use-operations";
import { useEvents, useSession, useSessionGraph } from "@/hooks/use-sessions";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorStatus } from "@/lib/api";

function eventSeverity(e: EventRead): Severity {
  if (e.canary_hit || e.instruction_canary_hit) return "critical";
  if (e.response_code !== null && e.response_code >= 400) return "medium";
  return "low";
}

const WEIGHT: Record<Severity, number> = {
  low: 0.2,
  medium: 0.5,
  high: 0.75,
  critical: 0.95,
};

function toTimeline(events: EventRead[]): TimelineItem[] {
  return events.map((e, i) => {
    const sev = eventSeverity(e);
    const tags: string[] = [];
    if (e.canary_hit) tags.push("canary hit");
    if (e.instruction_canary_hit) tags.push("instruction canary");
    return {
      id: e.id,
      at: e.occurred_at,
      title: `${i + 1}. ${eventSummary(e)}`,
      detail: `${e.protocol} ${e.action} from ${e.src_ip}`,
      severity: sev,
      weight: WEIGHT[sev],
      tags,
    };
  });
}

export default function SessionDetailPage() {
  const workspaceId = useWorkspaceId();
  const { sessionId } = useParams<{ sessionId: string }>();
  const session = useSession(workspaceId, sessionId);
  const events = useEvents(workspaceId, { sessionId });
  const graph = useSessionGraph(workspaceId, sessionId);
  const actorNames = useKnownActorNames(workspaceId);
  const s = session.data;

  const data = useMemo((): InvestigationData | null => {
    if (!s) return null;
    const n = s.narrative_details;
    return {
      title: `Session ${s.id.slice(0, 8)}`,
      crumbs: [
        "Sessions",
        s.classification.replace("_", " "),
        s.id.slice(0, 8),
      ],
      classification: s.classification,
      intent: s.intent,
      intentReasons: s.intent_detail?.reasons,
      status: s.status,
      timeline: toTimeline(events.items),
      timelineLoading: events.isLoading,
      summary: n?.narrative,
      objective: n?.objective_hypothesis,
      recommended: n?.recommended_actions,
      scores: s.scores,
      explanations: s.score_explanations,
      scoringVersion: s.scoring_version,
      techniques: s.techniques,
      source: [
        ["Source IPs", s.src_ips.join(", ") || "n/a"],
        ["Actor key", s.actor_key],
        [
          "Known actor",
          s.known_actor_id
            ? (actorNames.get(s.known_actor_id) ?? "deleted")
            : "none",
        ],
        ["Credential lineage", s.credential_lineage ?? "none"],
        [
          "Engagement",
          s.engagement_strategy
            ? `${s.engagement_strategy}: ${s.engagement_reason ?? ""}`
            : "none",
        ],
        ["Events", String(s.event_count)],
        ["Decoys involved", String(s.decoy_ids.length)],
        ["First seen", new Date(s.first_seen_at).toLocaleString()],
        ["Last seen", new Date(s.last_seen_at).toLocaleString()],
      ],
      prediction: s.predicted_next,
      graph: graph.data ?? null,
      graphLoading: graph.isLoading,
      backHref: `/workspaces/${workspaceId}/sessions`,
      agentHref: s.agent_fingerprint_id
        ? `/workspaces/${workspaceId}/agents/${s.agent_fingerprint_id}`
        : undefined,
      operation: s.operation_id
        ? {
            href: `/workspaces/${workspaceId}/operations/${s.operation_id}`,
            label: operationLabel(s.operation_id),
          }
        : undefined,
      rawEvents: events.items,
    };
  }, [
    s,
    events.items,
    events.isLoading,
    graph.data,
    graph.isLoading,
    workspaceId,
    actorNames,
  ]);

  if (session.isLoading) {
    return (
      <PageBody wide>
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </PageBody>
    );
  }
  if (session.isError) {
    return (
      <PageBody wide>
        <ErrorState
          title={
            apiErrorStatus(session.error) === 404
              ? "Session not found"
              : undefined
          }
          error={session.error}
          onRetry={() => session.refetch()}
        />
      </PageBody>
    );
  }
  if (!data) return null;
  return <InvestigationView data={data} />;
}
