// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { incidentsGet, incidentsList } from "@/client";
import type {
  CursorPageIncidentRead,
  IncidentDetail,
  IncidentRead,
} from "@/client/types.gen";

/** `sinceMs`: only incidents seen in the last `sinceMs` milliseconds (all when null). */
export function useIncidents(
  workspaceId: string,
  sinceMs: number | null = null,
) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "incidents", { sinceMs }],
    refetchInterval: 30_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageIncidentRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageIncidentRead> => {
      const { data } = await incidentsList({
        path: { workspace_id: workspaceId },
        query: {
          limit: 50,
          cursor: pageParam,
          since:
            sinceMs === null
              ? undefined
              : new Date(Date.now() - sinceMs).toISOString(),
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: IncidentRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useIncident(workspaceId: string, incidentId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "incident", incidentId],
    refetchInterval: 30_000,
    queryFn: async (): Promise<IncidentDetail> => {
      const { data } = await incidentsGet({
        path: { workspace_id: workspaceId, incident_id: incidentId },
        throwOnError: true,
      });
      return data;
    },
  });
}
