// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  eventsList,
  sessionsGet,
  sessionsGetGraph,
  sessionsList,
  sessionsRegenerateNarrative,
} from "@/client";
import type {
  Classification,
  CursorPageEventRead,
  CursorPageSessionRead,
  IntentStage,
  SessionRead,
} from "@/client/types.gen";

export type SessionFilters = {
  classification?: Classification;
  intent?: IntentStage;
  minScore?: number;
  decoyId?: string;
};

export function useSessions(workspaceId: string, filters: SessionFilters = {}) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "sessions", filters],
    refetchInterval: 5000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageSessionRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageSessionRead> => {
      const { data } = await sessionsList({
        path: { workspace_id: workspaceId },
        query: {
          classification: filters.classification,
          intent: filters.intent,
          min_score: filters.minScore,
          decoy_id: filters.decoyId,
          limit: 50,
          cursor: pageParam,
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: SessionRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useSession(workspaceId: string, sessionId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "session", sessionId],
    // Poll only while the session is active.
    refetchInterval: (q) => (q.state.data?.status === "closed" ? false : 5000),
    queryFn: async () => {
      const { data } = await sessionsGet({
        path: { workspace_id: workspaceId, session_id: sessionId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useSessionGraph(workspaceId: string, sessionId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "session", sessionId, "graph"],
    queryFn: async () => {
      const { data } = await sessionsGetGraph({
        path: { workspace_id: workspaceId, session_id: sessionId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useEvents(
  workspaceId: string,
  filter: { sessionId?: string; decoyId?: string },
) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "events", filter],
    refetchInterval: 5000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageEventRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageEventRead> => {
      const { data } = await eventsList({
        path: { workspace_id: workspaceId },
        query: {
          session_id: filter.sessionId,
          decoy_id: filter.decoyId,
          order: "asc",
          limit: 200,
          cursor: pageParam,
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useRegenerateNarrative(workspaceId: string, sessionId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      const { data } = await sessionsRegenerateNarrative({
        path: { workspace_id: workspaceId, session_id: sessionId },
        body: {},
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "session", sessionId],
      }),
  });
}

export function useSessionsByIds(workspaceId: string, ids: string[]) {
  return useQueries({
    queries: ids.map((id) => ({
      queryKey: ["workspace", workspaceId, "session", id],
      queryFn: async () => {
        const { data } = await sessionsGet({
          path: { workspace_id: workspaceId, session_id: id },
          throwOnError: true,
        });
        return data;
      },
    })),
  });
}
