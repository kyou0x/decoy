// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { rulesCreate, rulesDelete, rulesList, rulesUpdate } from "@/client";
import type { RuleCreate, RuleRead, RuleUpdate } from "@/client/types.gen";

function rulesKey(workspaceId: string) {
  return ["workspace", workspaceId, "rules"];
}

export function useRules(workspaceId: string) {
  return useQuery({
    queryKey: rulesKey(workspaceId),
    queryFn: async (): Promise<RuleRead[]> => {
      const { data } = await rulesList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useUpdateRule(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { ruleId: string; body: RuleUpdate }) => {
      const { data } = await rulesUpdate({
        path: { workspace_id: workspaceId, rule_id: v.ruleId },
        body: v.body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey(workspaceId) }),
  });
}

export function useCreateRule(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: RuleCreate) => {
      const { data } = await rulesCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey(workspaceId) }),
  });
}

/** Deletes a custom rule, or a workspace override (the built-in applies again). */
export function useDeleteRule(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (ruleId: string) => {
      await rulesDelete({
        path: { workspace_id: workspaceId, rule_id: ruleId },
        throwOnError: true,
      });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: rulesKey(workspaceId) }),
  });
}
