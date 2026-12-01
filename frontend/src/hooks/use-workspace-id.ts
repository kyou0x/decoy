"use client";

import { useParams } from "next/navigation";

export function useWorkspaceId(): string {
  const params = useParams<{ workspaceId: string }>();
  return params.workspaceId;
}
