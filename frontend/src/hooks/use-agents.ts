// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { agentsGet, agentsList } from "@/client";
import type {
  AgentFingerprintRead,
  CursorPageAgentFingerprintRead,
  LureLayer,
} from "@/client/types.gen";

export type AgentFilters = { since?: string; minLayer?: LureLayer };

export function useAgents(workspaceId: string, filters: AgentFilters = {}) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "agents", filters],
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageAgentFingerprintRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageAgentFingerprintRead> => {
      const { data } = await agentsList({
        path: { workspace_id: workspaceId },
        query: {
          since: filters.since,
          min_layer: filters.minLayer,
          limit: 50,
          cursor: pageParam,
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: AgentFingerprintRead[] =
    q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useAgent(workspaceId: string, agentId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "agent", agentId],
    queryFn: async () => {
      const { data } = await agentsGet({
        path: { workspace_id: workspaceId, agent_id: agentId },
        throwOnError: true,
      });
      return data;
    },
  });
}
