// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  decoysCreate,
  decoysGet,
  decoysGetArtifact,
  decoysList,
  decoysRotate,
  decoysUpdate,
  decoyTypesList,
} from "@/client";
import type {
  CursorPageDecoyRead,
  DecoyCreate,
  DecoyRead,
  DecoyUpdate,
  DecoyWithSecret,
} from "@/client/types.gen";

export function useDecoyTypes() {
  return useQuery({
    queryKey: ["decoy-types"],
    staleTime: 300_000,
    queryFn: async () => {
      const { data } = await decoyTypesList({ throwOnError: true });
      return data;
    },
  });
}

export function useDecoys(workspaceId: string) {
  const q = useInfiniteQuery({
    queryKey: ["workspace", workspaceId, "decoys"],
    initialPageParam: null as string | null,
    getNextPageParam: (last: CursorPageDecoyRead) =>
      last.next_cursor ?? undefined,
    queryFn: async ({ pageParam }): Promise<CursorPageDecoyRead> => {
      const { data } = await decoysList({
        path: { workspace_id: workspaceId },
        query: { limit: 50, cursor: pageParam },
        throwOnError: true,
      });
      return data;
    },
  });
  const items: DecoyRead[] = q.data?.pages.flatMap((p) => p.items) ?? [];
  return { ...q, items };
}

export function useDecoy(workspaceId: string, decoyId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "decoy", decoyId],
    queryFn: async () => {
      const { data } = await decoysGet({
        path: { workspace_id: workspaceId, decoy_id: decoyId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useDecoyArtifact(workspaceId: string, decoyId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "decoy", decoyId, "artifact"],
    queryFn: async () => {
      const { data } = await decoysGetArtifact({
        path: { workspace_id: workspaceId, decoy_id: decoyId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useCreateDecoy(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: DecoyCreate): Promise<DecoyWithSecret> => {
      const { data } = await decoysCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "decoys"] }),
  });
}

export function useUpdateDecoy(workspaceId: string, decoyId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: DecoyUpdate) => {
      const { data } = await decoysUpdate({
        path: { workspace_id: workspaceId, decoy_id: decoyId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId] }),
  });
}

export function useRotateDecoy(workspaceId: string, decoyId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (): Promise<DecoyWithSecret> => {
      const { data } = await decoysRotate({
        path: { workspace_id: workspaceId, decoy_id: decoyId },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId] }),
  });
}
