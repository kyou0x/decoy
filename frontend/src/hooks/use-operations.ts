// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { operationsGet, operationsList, sessionsList } from "@/client";
import type {
  CursorPageOperationRead,
  CursorPageSessionRead,
  LinkSignal,
  OperationDetail,
  OperationRead,
  SessionRead,
} from "@/client/types.gen";

/** Same as the API's `label`: `OP-` and the last six hex digits of the id. */
export function operationLabel(id: string): string {
  return `OP-${id.replaceAll("-", "").slice(-6).toUpperCase()}`;
}

export const SIGNAL_LABEL: Record<LinkSignal, string> = {
  handoff_lineage: "Handoff credential",
  shared_address: "Same address",
  decoy_credential: "Decoy credential",
  same_network: "Same network",
  agent_fingerprint: "Agent fingerprint",
  ja4h: "JA4H",
  user_agent: "User-Agent",
  timing: "Within an hour",
};

export function useOperations(workspaceId: string) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "operations"],
    refetchInterval: 30_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageOperationRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageOperationRead> => {
      const { data } = await operationsList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: OperationRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useOperation(workspaceId: string, operationId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "operation", operationId],
    refetchInterval: 30_000,
    queryFn: async (): Promise<OperationDetail> => {
      const { data } = await operationsGet({
        path: { workspace_id: workspaceId, operation_id: operationId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useOperationSessions(workspaceId: string, operationId: string) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "operation", operationId, "sessions"],
    refetchInterval: 30_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageSessionRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageSessionRead> => {
      const { data } = await sessionsList({
        path: { workspace_id: workspaceId },
        query: { operation_id: operationId, limit: 100, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: SessionRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}
