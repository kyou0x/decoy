// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { LabRunStatus } from "@/client/types.gen";
import { Badge } from "@/components/ui/badge";

export function RunStatusBadge({ value }: { value: LabRunStatus }) {
  const variant =
    value === "running"
      ? "default"
      : value === "failed"
        ? "destructive"
        : "secondary";
  return <Badge variant={variant}>{value}</Badge>;
}
