// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { AlertRead, EventRead, Severity } from "@/client/types.gen";
import type { TimelineItem } from "@/components/investigation/types";
import { eventSummary } from "@/components/sessions/timeline-tab";

const WEIGHT: Record<Severity, number> = {
  low: 0.2,
  medium: 0.5,
  high: 0.75,
  critical: 0.95,
};

function eventSeverity(e: EventRead): Severity {
  if (e.canary_hit || e.instruction_canary_hit) return "critical";
  if (e.response_code !== null && e.response_code >= 400) return "medium";
  return "low";
}

function eventItem(e: EventRead): TimelineItem {
  const sev = eventSeverity(e);
  const tags: string[] = [];
  if (e.canary_hit) tags.push("canary hit");
  if (e.instruction_canary_hit) tags.push("instruction canary");
  return {
    id: e.id,
    at: e.occurred_at,
    title: eventSummary(e),
    detail: `${e.protocol} ${e.action} from ${e.src_ip}`,
    severity: sev,
    weight: WEIGHT[sev],
    tags,
  };
}

function alertItem(a: AlertRead): TimelineItem {
  return {
    id: a.id,
    at: a.created_at,
    title: `Alert: ${a.title}`,
    detail: a.summary || undefined,
    severity: a.severity,
    weight: WEIGHT[a.severity],
    tags: ["alert", a.status, ...a.techniques],
  };
}

/** Events (and alerts, when given) in time order, numbered like investigation steps. */
export function toTimeline(
  events: EventRead[],
  alerts: AlertRead[] = [],
): TimelineItem[] {
  return [...events.map(eventItem), ...alerts.map(alertItem)]
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
    .map((t, i) => ({ ...t, title: `${i + 1}. ${t.title}` }));
}
