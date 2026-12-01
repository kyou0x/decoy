"use client";

import { useInfiniteQuery } from "@tanstack/react-query";
import { iocsExport, iocsList } from "@/client";
import type {
  CursorPageIocRead,
  IocExportFormat,
  IocRead,
  IocType,
} from "@/client/types.gen";

export type IocFilters = {
  type?: IocType;
  minConfidence?: number;
  since?: string;
  agentId?: string;
};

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
    },
    throwOnError: true,
  });
  return typeof data === "string" ? data : JSON.stringify(data, null, 2);
}
