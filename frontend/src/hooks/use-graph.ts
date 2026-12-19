// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useQuery } from "@tanstack/react-query";
import { graphGet } from "@/client";

export function useWorkspaceGraph(workspaceId: string, since: string | null) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "graph", { since }],
    refetchInterval: 15000,
    queryFn: async () => {
      const { data } = await graphGet({
        path: { workspace_id: workspaceId },
        query: { since },
        throwOnError: true,
      });
      return data;
    },
  });
}
