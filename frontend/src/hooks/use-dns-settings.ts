// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { dnsSettingsGet, dnsSettingsPut } from "@/client";
import type { DnsSettings } from "@/client/types.gen";

export function useDnsSettings(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "dns-settings"],
    queryFn: async (): Promise<DnsSettings> => {
      const { data } = await dnsSettingsGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useUpdateDnsSettings(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: DnsSettings) => {
      const { data } = await dnsSettingsPut({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: (data) => {
      qc.setQueryData(["workspace", workspaceId, "dns-settings"], data);
      // Artifacts embed the DNS canary name: refetch them.
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "decoy"] });
    },
  });
}

/** `<canary_id>.<zone>`, or null when DNS canaries are off. */
export function dnsCanaryHost(canaryId: string, zone: string | undefined) {
  return zone ? `${canaryId}.${zone}` : null;
}
