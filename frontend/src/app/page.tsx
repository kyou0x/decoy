// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { ErrorState } from "@/components/common/error-state";
import { useMe } from "@/hooks/use-auth";
import { apiErrorStatus } from "@/lib/api";

export default function Home() {
  const router = useRouter();
  const me = useMe();
  const unauthorized = me.isError && apiErrorStatus(me.error) === 401;
  const ws = me.data?.workspaces[0];
  useEffect(() => {
    if (unauthorized) router.replace("/sign-in");
    if (ws) router.replace(`/workspaces/${ws.id}/overview`);
  }, [unauthorized, ws, router]);

  if (me.isError && !unauthorized) {
    return (
      <main className="flex min-h-screen items-center justify-center p-4">
        <ErrorState error={me.error} onRetry={() => me.refetch()} />
      </main>
    );
  }
  if (me.data && !ws) {
    return (
      <main className="flex min-h-screen items-center justify-center p-4">
        <p className="max-w-sm text-center text-sm text-muted-foreground">
          Your account has no workspace yet. Ask an organization owner to add
          you to one.
        </p>
      </main>
    );
  }
  return (
    <main className="flex min-h-screen items-center justify-center">
      <p className="text-sm text-muted-foreground">Loading...</p>
    </main>
  );
}
