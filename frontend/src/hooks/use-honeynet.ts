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
  honeynetAttribution,
  honeynetCellsList,
  honeynetCellsStop,
  honeynetStatus,
} from "@/client";
import type {
  CursorPageHoneynetCellRead,
  HoneynetAttribution,
  HoneynetCellRead,
  HoneynetStatus,
} from "@/client/types.gen";

export function useHoneynetStatus(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "honeynet", "status"],
    refetchInterval: 30_000,
    queryFn: async (): Promise<HoneynetStatus> => {
      const { data } = await honeynetStatus({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useHoneynetCells(workspaceId: string) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "honeynet", "cells"],
    refetchInterval: 15_000,
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageHoneynetCellRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageHoneynetCellRead> => {
      const { data } = await honeynetCellsList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: HoneynetCellRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useStopCell(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (cellId: string) => {
      const { data } = await honeynetCellsStop({
        path: { workspace_id: workspaceId, cell_id: cellId },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "honeynet"],
      }),
  });
}

export function useHoneynetAttribution(workspaceId: string, value: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "honeynet", "attribution", value],
    enabled: value.length >= 4,
    queryFn: async (): Promise<HoneynetAttribution[]> => {
      const { data } = await honeynetAttribution({
        path: { workspace_id: workspaceId },
        query: { value },
        throwOnError: true,
      });
      return data;
    },
  });
}
