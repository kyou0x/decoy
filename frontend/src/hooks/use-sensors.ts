// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { sensorsCreate, sensorsDelete, sensorsList } from "@/client";
import type {
  SensorCreate,
  SensorEnrolled,
  SensorRead,
} from "@/client/types.gen";

export function useSensors(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "sensors"],
    refetchInterval: 10000,
    queryFn: async (): Promise<SensorRead[]> => {
      const { data } = await sensorsList({
        path: { workspace_id: workspaceId },
        query: { limit: 100 },
        throwOnError: true,
      });
      return data.items;
    },
  });
}

export function useDeleteSensor(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (sensorId: string) => {
      await sensorsDelete({
        path: { workspace_id: workspaceId, sensor_id: sensorId },
        throwOnError: true,
      });
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "sensors"] }),
  });
}

export function useEnrollSensor(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: SensorCreate): Promise<SensorEnrolled> => {
      const { data } = await sensorsCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["workspace", workspaceId, "sensors"] }),
  });
}
