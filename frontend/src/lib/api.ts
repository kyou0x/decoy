// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { client } from "@/client/client.gen";

// Generated paths already include `/api/v1/...`, so the base is the origin.
// Browser: same origin (Caddy in prod, Next rewrite in dev).
client.setConfig({ baseURL: "", withCredentials: true });

export function apiErrorMessage(error: unknown): string {
  if (typeof error === "object" && error !== null) {
    const resp = (error as { response?: { data?: { detail?: unknown } } })
      .response;
    const detail = resp?.data?.detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) {
      return detail
        .map((d) => (d as { msg?: string }).msg ?? "Invalid input")
        .join("; ");
    }
    if (error instanceof Error) return error.message;
  }
  return "Something went wrong";
}

export function apiErrorStatus(error: unknown): number | undefined {
  if (typeof error === "object" && error !== null) {
    return (error as { response?: { status?: number } }).response?.status;
  }
  return undefined;
}

export { client };
