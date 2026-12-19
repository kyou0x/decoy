// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { alertsList, alertsStats, alertsUpdate } from "@/client";
import type {
  AlertRead,
  AlertStats,
  AlertStatus,
  CursorPageAlertRead,
} from "@/client/types.gen";

/** Triage feedback per rule (false-positive rate) over the last `days` days. */
export function useAlertStats(workspaceId: string, days = 30) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "alerts", "stats", days],
    queryFn: async (): Promise<AlertStats> => {
      const { data } = await alertsStats({
        path: { workspace_id: workspaceId },
        query: { days },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useAlerts(workspaceId: string, status?: AlertStatus[]) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "alerts", { status }],
    refetchInterval: 10000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageAlertRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageAlertRead> => {
      const { data } = await alertsList({
        path: { workspace_id: workspaceId },
        query: { status, limit: 50, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: AlertRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useUpdateAlert(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { alertId: string; status: AlertStatus }) => {
      const { data } = await alertsUpdate({
        path: { workspace_id: workspaceId, alert_id: v.alertId },
        body: { status: v.status },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId] }),
  });
}
