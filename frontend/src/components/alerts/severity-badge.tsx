// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { AlertStatus, Severity } from "@/client/types.gen";
import { Badge } from "@/components/ui/badge";
import { titleCase } from "@/lib/format";

const SEV_COLOR: Record<Severity, string> = {
  low: "var(--sev-low)",
  medium: "var(--sev-medium)",
  high: "var(--sev-high)",
  critical: "var(--sev-critical)",
};

export function SeverityBadge({ value }: { value: Severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium">
      <span
        className="size-2 rounded-full"
        style={{ backgroundColor: SEV_COLOR[value] }}
      />
      {titleCase(value)}
    </span>
  );
}

export function AlertStatusBadge({ value }: { value: AlertStatus }) {
  const variant = value === "open" ? "default" : "secondary";
  return <Badge variant={variant}>{titleCase(value)}</Badge>;
}
