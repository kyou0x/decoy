// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query";
import { iocsExport, iocsList, iocsRestore, iocsRevoke } from "@/client";
import type {
  CursorPageIocRead,
  IocExportFormat,
  IocRead,
  IocState,
  IocType,
} from "@/client/types.gen";

export type IocFilters = {
  type?: IocType;
  minConfidence?: number;
  since?: string;
  agentId?: string;
  state?: IocState;
};

/** Revoke (`reason` set) or restore an IOC. */
export function useSetIocRevoked(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { iocId: string; reason: string | null }) => {
      const path = { workspace_id: workspaceId, ioc_id: v.iocId };
      const { data } =
        v.reason === null
          ? await iocsRestore({ path, throwOnError: true })
          : await iocsRevoke({
              path,
              body: { reason: v.reason },
              throwOnError: true,
            });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "iocs"] }),
  });
}

export function useIocs(workspaceId: string, filters: IocFilters = {}) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "iocs", filters],
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageIocRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageIocRead> => {
      const { data } = await iocsList({
        path: { workspace_id: workspaceId },
        query: {
          type: filters.type ? [filters.type] : undefined,
          min_confidence: filters.minConfidence,
          since: filters.since,
          agent_fingerprint_id: filters.agentId,
          state: filters.state ? [filters.state] : undefined,
          limit: 100,
          cursor: pageParam,
        },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: IocRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export async function fetchIocExport(
  workspaceId: string,
  format: IocExportFormat,
  filters: IocFilters,
): Promise<string> {
  const { data } = await iocsExport({
    path: { workspace_id: workspaceId },
    query: {
      format,
      type: filters.type ? [filters.type] : undefined,
      min_confidence: filters.minConfidence,
      since: filters.since,
      state: filters.state ? [filters.state] : undefined,
    },
    throwOnError: true,
  });
  return typeof data === "string" ? data : JSON.stringify(data, null, 2);
}
