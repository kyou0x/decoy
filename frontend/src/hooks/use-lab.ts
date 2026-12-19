// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  labCalibrationGet,
  labRunsCreate,
  labRunsGet,
  labRunsList,
  labScenariosList,
} from "@/client";
import type {
  CursorPageLabRunRead,
  LabRunCreate,
  LabRunRead,
} from "@/client/types.gen";

export function useLabScenarios() {
  return useQuery({
    queryKey: ["lab", "scenarios"],
    queryFn: async () => {
      const { data } = await labScenariosList({ throwOnError: true });
      return data;
    },
  });
}

export function useLabRuns(workspaceId: string) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "lab-runs"],
    refetchInterval: 5000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageLabRunRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageLabRunRead> => {
      const { data } = await labRunsList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: LabRunRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useLabRun(workspaceId: string, runId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "lab-run", runId],
    refetchInterval: (q) =>
      q.state.data?.status === "running" || q.state.data?.status === "queued"
        ? 5000
        : false,
    queryFn: async () => {
      const { data } = await labRunsGet({
        path: { workspace_id: workspaceId, run_id: runId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useLabCalibration(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "lab-calibration"],
    queryFn: async () => {
      const { data } = await labCalibrationGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useCreateLabRun(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: LabRunCreate): Promise<LabRunRead> => {
      const { data } = await labRunsCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "lab-runs"],
      }),
  });
}
