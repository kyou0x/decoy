"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  authLogin,
  authLogout,
  authMe,
  authOidcConfig,
  authRegister,
  workspacesGet,
} from "@/client";
import type { LoginRequest, RegisterRequest } from "@/client/types.gen";

export async function fetchMe() {
  const { data } = await authMe({ throwOnError: true });
  return data;
}

export function useMe() {
  return useQuery({ queryKey: ["me"], retry: false, queryFn: fetchMe });
}

/** Whether OpenID Connect single sign-on is configured (public endpoint). */
export function useOidcConfig() {
  return useQuery({
    queryKey: ["oidc-config"],
    retry: false,
    staleTime: Number.POSITIVE_INFINITY,
    queryFn: async () => {
      const { data } = await authOidcConfig({ throwOnError: true });
      return data;
    },
  });
}

export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: LoginRequest) => {
      await authLogin({ body, throwOnError: true });
      return null;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["me"] }),
  });
}

export function useRegister() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async (body: RegisterRequest) => {
      await authRegister({ body, throwOnError: true });
      return null;
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["me"] }),
  });
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: async () => {
      await authLogout({ throwOnError: true });
    },
    onSuccess: () => qc.clear(),
  });
}

export function useWorkspace(workspaceId: string) {
  return useQuery({
    queryKey: ["workspace", workspaceId, "self"],
    retry: false,
    staleTime: 60_000,
    queryFn: async () => {
      const { data } = await workspacesGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
}
