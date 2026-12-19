// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  privacyErasure,
  privacyErasurePreview,
  privacySettingsGet,
  privacySettingsPut,
} from "@/client";
import type { ErasureRequest, PrivacySettings } from "@/client/types.gen";

export function usePrivacySettings(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "privacy-settings"],
    queryFn: async () => {
      const { data } = await privacySettingsGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useUpdatePrivacySettings(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: PrivacySettings) => {
      const { data } = await privacySettingsPut({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "privacy-settings"],
      }),
  });
}

export function useErasurePreview(workspaceId: string) {
  return useMutation({
    mutationFn: async (body: ErasureRequest) => {
      const { data } = await privacyErasurePreview({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useErase(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: ErasureRequest) => {
      const { data } = await privacyErasure({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    // Events, sessions, alerts and IOCs may all have changed.
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId] }),
  });
}
