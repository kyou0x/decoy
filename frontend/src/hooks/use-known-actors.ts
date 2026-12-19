// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import {
  knownActorsCreate,
  knownActorsDelete,
  knownActorsList,
  knownActorsRotateKey,
  knownActorsSimulate,
  knownActorsUpdate,
  precisionSettingsGet,
  precisionSettingsUpdate,
} from "@/client";
import type {
  KnownActorCreate,
  KnownActorRead,
  KnownActorSaved,
  KnownActorSimulate,
  KnownActorSimulation,
  KnownActorUpdate,
  PrecisionSettings,
  PrecisionSettingsUpdate,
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

/** Dry run of a definition against recent sessions; stores nothing. */
export function useSimulateKnownActor(workspaceId: string) {
  return useMutation({
    mutationFn: async (
      body: KnownActorSimulate,
    ): Promise<KnownActorSimulation> => {
      const { data } = await knownActorsSimulate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
  });
}

function precisionKey(workspaceId: string) {
  return ["workspace", workspaceId, "precision-settings"];
}

export function usePrecisionSettings(workspaceId: string) {
  return useQuery({
    queryKey: precisionKey(workspaceId),
    queryFn: async (): Promise<PrecisionSettings> => {
      const { data } = await precisionSettingsGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useUpdatePrecisionSettings(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: PrecisionSettingsUpdate) => {
      const { data } = await precisionSettingsUpdate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: (data) => qc.setQueryData(precisionKey(workspaceId), data),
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
