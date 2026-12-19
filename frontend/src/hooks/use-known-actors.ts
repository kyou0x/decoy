"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import {
  knownActorsCreate,
  knownActorsDelete,
  knownActorsList,
  knownActorsRotateKey,
  knownActorsUpdate,
} from "@/client";
import type {
  KnownActorCreate,
  KnownActorRead,
  KnownActorSaved,
  KnownActorUpdate,
} from "@/client/types.gen";

function actorsKey(workspaceId: string) {
  return ["workspace", workspaceId, "known-actors"];
}

export function useKnownActors(workspaceId: string) {
  return useQuery({
    queryKey: actorsKey(workspaceId),
    queryFn: async (): Promise<KnownActorRead[]> => {
      const { data } = await knownActorsList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

/** Known actor names by id, for alert and session badges. */
export function useKnownActorNames(workspaceId: string): Map<string, string> {
  const { data } = useKnownActors(workspaceId);
  return useMemo(
    () => new Map((data ?? []).map((a) => [a.id, a.name])),
    [data],
  );
}

export function useSaveKnownActor(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      v:
        | { id: null; body: KnownActorCreate }
        | { id: string; body: KnownActorUpdate },
    ): Promise<KnownActorSaved> => {
      if (v.id === null) {
        const { data } = await knownActorsCreate({
          path: { workspace_id: workspaceId },
          body: v.body,
          throwOnError: true,
        });
        return data;
      }
      const { data } = await knownActorsUpdate({
        path: { workspace_id: workspaceId, actor_id: v.id },
        body: v.body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: actorsKey(workspaceId) }),
  });
}

export function useRotateKnownActorKey(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (actorId: string): Promise<KnownActorSaved> => {
      const { data } = await knownActorsRotateKey({
        path: { workspace_id: workspaceId, actor_id: actorId },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: actorsKey(workspaceId) }),
  });
}

export function useDeleteKnownActor(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (actorId: string) => {
      await knownActorsDelete({
        path: { workspace_id: workspaceId, actor_id: actorId },
        throwOnError: true,
      });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: actorsKey(workspaceId) }),
  });
}
