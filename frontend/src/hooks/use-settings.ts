// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  apiKeysCreate,
  apiKeysDelete,
  apiKeysList,
  membersCreate,
  membersDelete,
  membersList,
} from "@/client";
import type {
  ApiKeyCreated,
  ApiKeyRead,
  MemberCreate,
  MemberRead,
} from "@/client/types.gen";

export function useMembers(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "members"],
    queryFn: async (): Promise<MemberRead[]> => {
      const { data } = await membersList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useAddMember(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: MemberCreate) => {
      const { data } = await membersCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "members"] }),
  });
}

export function useRemoveMember(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (userId: string) => {
      await membersDelete({
        path: { workspace_id: workspaceId, user_id: userId },
        throwOnError: true,
      });
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "members"] }),
  });
}

export function useApiKeys(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "api-keys"],
    queryFn: async (): Promise<ApiKeyRead[]> => {
      const { data } = await apiKeysList({
        path: { workspace_id: workspaceId },
        query: { limit: 100 },
        throwOnError: true,
      });
      return data.items;
    },
  });
}

export function useCreateApiKey(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (name: string): Promise<ApiKeyCreated> => {
      const { data } = await apiKeysCreate({
        path: { workspace_id: workspaceId },
        body: { name },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "api-keys"],
      }),
  });
}

export function useRevokeApiKey(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (apiKeyId: string) => {
      await apiKeysDelete({
        path: { workspace_id: workspaceId, api_key_id: apiKeyId },
        throwOnError: true,
      });
    },
    onSuccess: () =>
      qc.invalidateQueries({
        queryKey: ["workspace", workspaceId, "api-keys"],
      }),
  });
}
