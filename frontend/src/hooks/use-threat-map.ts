// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useQuery } from "@tanstack/react-query";
import { threatMapGet } from "@/client";
import type { ThreatMapRead } from "@/client/types.gen";

/** Activity by source country over the last `windowMs` milliseconds. */
export function useThreatMap(
  workspaceId: string,
  windowMs: number,
  live: boolean,
) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "threat-map", { windowMs }],
    refetchInterval: live ? 10_000 : false,
    placeholderData: (prev) => prev,
    queryFn: async (): Promise<ThreatMapRead> => {
      const { data } = await threatMapGet({
        path: { workspace_id: workspaceId },
        query: { since: new Date(Date.now() - windowMs).toISOString() },
        throwOnError: true,
      });
      return data;
    },
  });
}
