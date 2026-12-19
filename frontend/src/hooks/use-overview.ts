// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useQuery } from "@tanstack/react-query";
import { overviewGet } from "@/client";
import type { OverviewWindow } from "@/client/types.gen";

export function useOverview(workspaceId: string, window: OverviewWindow) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "overview", { window }],
    refetchInterval: 5000,
    queryFn: async () => {
      const { data } = await overviewGet({
        path: { workspace_id: workspaceId },
        query: { window },
        throwOnError: true,
      });
      return data;
    },
  });
}
