// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import Link from "next/link";
import { ErrorState } from "@/components/common/error-state";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { useWorkspace } from "@/hooks/use-auth";
import { apiErrorStatus } from "@/lib/api";

/** Validates the workspace id from the URL before rendering the shell pages. */
export function WorkspaceGuard({
  workspaceId,
  children,
}: {
  workspaceId: string;
  children: React.ReactNode;
}) {
  const ws = useWorkspace(workspaceId);
  if (ws.isLoading) {
    return (
      <div className="space-y-3 p-6">
        <Skeleton className="h-8 w-56" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (ws.isError) {
    const status = apiErrorStatus(ws.error);
    if (status === 404 || status === 403 || status === 422) {
      return (
        <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
          <p className="text-lg font-semibold">Workspace not found</p>
          <p className="max-w-sm text-sm text-muted-foreground">
            This workspace does not exist or you do not have access to it.
          </p>
          <Button asChild variant="outline" size="sm">
            <Link href="/">Go to your workspaces</Link>
          </Button>
        </div>
      );
    }
    return (
      <div className="p-6">
        <ErrorState error={ws.error} onRetry={() => ws.refetch()} />
      </div>
    );
  }
  return <>{children}</>;
}
