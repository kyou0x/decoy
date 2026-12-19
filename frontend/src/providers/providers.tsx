// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  QueryCache,
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";
import { ThemeProvider } from "next-themes";
import { useState } from "react";
import { Toaster } from "@/components/ui/sonner";
import { apiErrorStatus } from "@/lib/api";

const PUBLIC = ["/sign-in", "/sign-up"];
let redirecting = false;

// An expired or invalid session cookie passes the middleware but fails the API.
// Send the user to sign-in once; sign-in is public, so this cannot loop.
function onUnauthorized(error: unknown) {
  if (apiErrorStatus(error) !== 401 || redirecting) return;
  if (PUBLIC.some((p) => window.location.pathname.startsWith(p))) return;
  redirecting = true;
  window.location.replace("/sign-in");
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        queryCache: new QueryCache({ onError: onUnauthorized }),
        defaultOptions: {
          queries: { staleTime: 2000, retry: 1, refetchOnWindowFocus: false },
        },
      }),
  );
  return (
    <ThemeProvider attribute="class" defaultTheme="dark" enableSystem={false}>
      <QueryClientProvider client={queryClient}>
        {children}
        <Toaster />
      </QueryClientProvider>
    </ThemeProvider>
  );
}
