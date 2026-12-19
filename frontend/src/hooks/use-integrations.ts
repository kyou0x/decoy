// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  integrationsCreate,
  integrationsDelete,
  integrationsList,
  integrationsTest,
  integrationsUpdate,
} from "@/client";
import type {
  IntegrationCreateWritable,
  IntegrationRead,
  IntegrationTestResult,
  IntegrationUpdateWritable,
} from "@/client/types.gen";

export function useIntegrations(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "integrations"],
    queryFn: async (): Promise<IntegrationRead[]> => {
      const { data } = await integrationsList({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}

function useInvalidate(workspaceId: string) {
  const qc = useQueryClient();
  return () =>
    qc.invalidateQueries({
      queryKey: ["workspace", workspaceId, "integrations"],
    });
}

export function useCreateIntegration(workspaceId: string) {
  const invalidate = useInvalidate(workspaceId);
  return useMutation({
    mutationFn: async (body: IntegrationCreateWritable) => {
      const { data } = await integrationsCreate({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: invalidate,
  });
}

export function useUpdateIntegration(workspaceId: string) {
  const invalidate = useInvalidate(workspaceId);
  return useMutation({
    mutationFn: async (v: { id: string; body: IntegrationUpdateWritable }) => {
      const { data } = await integrationsUpdate({
        path: { workspace_id: workspaceId, integration_id: v.id },
        body: v.body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: invalidate,
  });
}

export function useDeleteIntegration(workspaceId: string) {
  const invalidate = useInvalidate(workspaceId);
  return useMutation({
    mutationFn: async (integrationId: string) => {
      await integrationsDelete({
        path: { workspace_id: workspaceId, integration_id: integrationId },
        throwOnError: true,
      });
    },
    onSuccess: invalidate,
  });
}

export function useTestIntegration(workspaceId: string) {
  const invalidate = useInvalidate(workspaceId);
  return useMutation({
    mutationFn: async (
      integrationId: string,
    ): Promise<IntegrationTestResult> => {
      const { data } = await integrationsTest({
        path: { workspace_id: workspaceId, integration_id: integrationId },
        throwOnError: true,
      });
      return data;
    },
    onSuccess: invalidate,
  });
}
