// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  lureSettingsGet,
  lureSettingsUpdate,
  lureVariantStats,
} from "@/client";
import type { LureSettingsUpdate } from "@/client/types.gen";

export function useLureSettings(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "lure-settings"],
    queryFn: async () => {
      const { data } = await lureSettingsGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useLureVariantStats(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "lure-settings", "variant-stats"],
    queryFn: async () => {
      const { data } = await lureVariantStats({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useUpdateLureSettings(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: LureSettingsUpdate) => {
      const { data } = await lureSettingsUpdate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "lure-settings"],
      }),
  });
}
