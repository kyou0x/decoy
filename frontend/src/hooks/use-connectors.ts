// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  connectorActionsDecide,
  connectorActionsList,
  connectorsCatalog,
  connectorsCreate,
  connectorsDelete,
  connectorsList,
  connectorsUpdate,
} from "@/client";
import type {
  ConnectorActionRead,
  ConnectorActionStatus,
  ConnectorCreate,
  ConnectorKind,
  ConnectorRead,
  ConnectorUpdate,
} from "@/client/types.gen";

const key = (workspaceId: string, ...rest: string[]) => [
  "workspace",
  workspaceId,
  "connectors",
  ...rest,
];

export function useConnectorCatalog(workspaceId: string) {
  return useQuery({
    queryKey: key(workspaceId, "catalog"),
    queryFn: async (): Promise<ConnectorKind[]> => {
      const { data } = await connectorsCatalog({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useConnectors(workspaceId: string) {
  return useQuery({
    queryKey: key(workspaceId, "list"),
    refetchInterval: 30_000,
    queryFn: async (): Promise<ConnectorRead[]> => {
      const { data } = await connectorsList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useSaveConnector(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (
      v:
        | { id: null; body: ConnectorCreate }
        | { id: string; body: ConnectorUpdate },
    ): Promise<ConnectorRead> => {
      if (v.id === null) {
        const { data } = await connectorsCreate({
          path: { workspace_id: workspaceId },
          body: v.body,
          throwOnError: true,
        });
        return data;
      }
      const { data } = await connectorsUpdate({
        path: { workspace_id: workspaceId, connector_id: v.id },
        body: v.body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: key(workspaceId) }),
  });
}

export function useDeleteConnector(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await connectorsDelete({
        path: { workspace_id: workspaceId, connector_id: id },
        throwOnError: true,
      });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: key(workspaceId) }),
  });
}

export function useConnectorActions(
  workspaceId: string,
  status?: ConnectorActionStatus[],
) {
  return useQuery({
    queryKey: key(workspaceId, "actions", ...(status ?? [])),
    refetchInterval: 30_000,
    queryFn: async (): Promise<ConnectorActionRead[]> => {
      const { data } = await connectorActionsList({
        path: { workspace_id: workspaceId },
        query: { status },
        throwOnError: true,
      });
      return data;
    },
  });
}

export function useDecideAction(workspaceId: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (v: { id: string; approve: boolean }) => {
      const { data } = await connectorActionsDecide({
        path: { workspace_id: workspaceId, action_id: v.id },
        body: { approve: v.approve },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: key(workspaceId, "actions") }),
  });
}
