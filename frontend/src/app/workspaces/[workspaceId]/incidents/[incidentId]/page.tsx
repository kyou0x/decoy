// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useParams } from "next/navigation";
import { useMemo } from "react";
import { ErrorState } from "@/components/common/error-state";
import { PageBody } from "@/components/common/page-header";
import { InvestigationView } from "@/components/investigation/investigation-view";
import { toTimeline } from "@/components/investigation/timeline";
import type {
  InvestigationData,
  KeyValue,
} from "@/components/investigation/types";
import { Skeleton } from "@/components/ui/skeleton";
import { useIncident } from "@/hooks/use-incidents";
import { operationLabel } from "@/hooks/use-operations";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorStatus } from "@/lib/api";

function preview(values: string[], n = 4): string {
  if (values.length === 0) return "none";
  const head = values.slice(0, n).join(", ");
  return values.length > n ? `${head} +${values.length - n}` : head;
}

export default function IncidentDetailPage() {
  const workspaceId = useWorkspaceId();
  const { incidentId } = useParams<{ incidentId: string }>();
  const incident = useIncident(workspaceId, incidentId);
  const d = incident.data;

  const data = useMemo((): InvestigationData | null => {
    if (!d) return null;
    const source: KeyValue[] = [
      ["Source IPs", preview(d.src_ips)],
      [
        "Origins",
        preview(
          d.origins.map(
            (o) =>
              `${o.country_name ?? o.country ?? "Unknown"} (${o.src_ips.length})`,
          ),
        ),
      ],
      ["Sessions", String(d.session_count)],
      ["Events", String(d.event_count)],
      ["Alerts", `${d.open_alert_count} open / ${d.alert_count}`],
      ["Decoys involved", preview(d.decoys.map((x) => x.name))],
      [
        "IOCs",
        preview(
          d.iocs.map((i) => `${i.type}: ${i.value.slice(0, 60)}`),
          3,
        ),
      ],
      ["First seen", new Date(d.first_seen_at).toLocaleString()],
      ["Last seen", new Date(d.last_seen_at).toLocaleString()],
    ];
    return {
      title: d.title,
      crumbs: [
        "Incidents",
        d.kind === "operation" ? "Operation" : "Alert group",
        d.label,
      ],
      classification: d.classification,
      intent: d.intent,
      status: d.status,
      timeline: toTimeline(d.events, d.alerts),
      summary: d.narrative?.narrative,
      objective: d.narrative?.objective_hypothesis,
      recommended: d.narrative?.recommended_actions,
      scores: d.scores,
      explanations: d.score_explanations,
      scoringVersion: d.scoring_version,
      techniques: d.techniques_detail,
      source,
      prediction: d.prediction,
      graph: d.graph,
      backHref: `/workspaces/${workspaceId}/incidents`,
      operation: d.operation_id
        ? {
            href: `/workspaces/${workspaceId}/operations/${d.operation_id}`,
            label: operationLabel(d.operation_id),
          }
        : undefined,
      rawEvents: {
        alerts: d.alerts,
        iocs: d.iocs,
        sessions: d.sessions,
        events: d.events,
      },
    };
  }, [d, workspaceId]);

  if (incident.isLoading) {
    return (
      <PageBody wide>
        <Skeleton className="h-24 w-full" />
        <Skeleton className="h-64 w-full" />
      </PageBody>
    );
  }
  if (incident.isError) {
    return (
      <PageBody wide>
        <ErrorState
          title={
            apiErrorStatus(incident.error) === 404
              ? "Incident not found"
              : undefined
          }
          error={incident.error}
          onRetry={() => incident.refetch()}
        />
      </PageBody>
    );
  }
  if (!data) return null;
  return <InvestigationView data={data} />;
}
