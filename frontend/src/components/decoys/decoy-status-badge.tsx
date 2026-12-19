// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { DecoyStatus } from "@/client/types.gen";
import { Badge } from "@/components/ui/badge";

export function DecoyStatusBadge({ value }: { value: DecoyStatus }) {
  const variant = value === "active" ? "default" : "secondary";
  return <Badge variant={variant}>{value}</Badge>;
}
