// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query";
import { aiFindingsList, aiFindingsUpdate } from "@/client";
import type {
  AiFindingRead,
  AiFindingStatus,
  CursorPageAiFindingRead,
} from "@/client/types.gen";

export function useAiFindings(
  workspaceId: string,
  params: { status?: AiFindingStatus[]; internalAgentId?: string | null },
) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "ai-findings", params],
    refetchInterval: 10000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageAiFindingRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageAiFindingRead> => {
      const { data } = await aiFindingsList({
        path: { workspace_id: workspaceId },
        query: {
          status: params.status,
          internal_agent_id: params.internalAgentId ?? undefined,
          limit: 50,
          cursor: pageParam,
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: AiFindingRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useUpdateAiFinding(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { findingId: string; status: AiFindingStatus }) => {
      const { data } = await aiFindingsUpdate({
        path: { workspace_id: workspaceId, finding_id: v.findingId },
        body: { status: v.status },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "ai-findings"],
      }),
  });
}
