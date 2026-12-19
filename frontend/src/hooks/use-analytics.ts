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
  analyticsHealth,
  findingsList,
  huntsCreate,
  huntsGet,
  huntsList,
  patientZeroGet,
} from "@/client";
import type {
  AnalyticsHealth,
  CursorPageFindingRead,
  CursorPageHuntRead,
  DetectorKind,
  FindingRead,
  HuntDetail,
  HuntRead,
  HuntStatus,
  IndicatorKind,
  PatientZero,
} from "@/client/types.gen";

export const INDICATOR_LABEL: Record<IndicatorKind, string> = {
  src_ip: "Attacker address",
  canary: "Canary name",
  decoy_host: "Decoy hostname",
  ja4: "JA4",
  ja4h: "JA4H",
  user_agent: "User-Agent",
};

export const DETECTOR_LABEL: Record<DetectorKind, string> = {
  window_rule: "Window rule",
  baseline: "Baseline",
  isolation_forest: "Isolation Forest",
  supervised: "Model",
};

export const HUNT_STATUS_LABEL: Record<HuntStatus, string> = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  failed: "Failed",
};

export function useAnalyticsHealth(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "analytics", "health"],
    refetchInterval: 60_000,
    queryFn: async (): Promise<AnalyticsHealth> => {
      const { data } = await analyticsHealth({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useHunts(
  workspaceId: string,
  params: { status?: HuntStatus } = {},
) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "hunts", params],
    refetchInterval: 15_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageHuntRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageHuntRead> => {
      const { data } = await huntsList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam, status: params.status },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: HuntRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useHunt(workspaceId: string, huntId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "hunt", huntId],
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "queued" || status === "running" ? 5_000 : false;
    },
    queryFn: async (): Promise<HuntDetail> => {
      const { data } = await huntsGet({
        path: { workspace_id: workspaceId, hunt_id: huntId },
        throwOnError: true,
      });
      return data;
    },
  });
}

/** Patient zero of a session or of every session of an operation (one of the two). */
export function usePatientZero(
  workspaceId: string,
  subject: { sessionId: string } | { operationId: string },
) {
  const query =
    "sessionId" in subject
      ? { session_id: subject.sessionId }
      : { operation_id: subject.operationId };
  return useQuery({
    queryKey: ["workspace", workspaceId, "patient-zero", query],
    refetchInterval: (q) =>
      q.state.data?.status === "pending" ? 10_000 : 60_000,
    queryFn: async (): Promise<PatientZero> => {
      const { data } = await patientZeroGet({
        path: { workspace_id: workspaceId },
        query,
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useCreateHunt(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (sessionId: string) => {
      const { data } = await huntsCreate({
        path: { workspace_id: workspaceId },
        body: { session_id: sessionId },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "hunts"] });
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "patient-zero"],
      });
    },
  });
}

export function useFindings(
  workspaceId: string,
  params: { detector?: DetectorKind } = {},
) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "findings", params],
    refetchInterval: 60_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageFindingRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageFindingRead> => {
      const { data } = await findingsList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam, detector: params.detector },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: FindingRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}
