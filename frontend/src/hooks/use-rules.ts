"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { rulesList, rulesUpdate } from "@/client";
import type { RuleRead } from "@/client/types.gen";

export function useRules(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "rules"],
    queryFn: async (): Promise<RuleRead[]> => {
      const { data } = await rulesList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useToggleRule(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { ruleId: string; enabled: boolean }) => {
      const { data } = await rulesUpdate({
        path: { workspace_id: workspaceId, rule_id: v.ruleId },
        body: { enabled: v.enabled },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "rules"] }),
  });
}
