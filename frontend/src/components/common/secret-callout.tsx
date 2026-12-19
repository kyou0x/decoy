// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { TriangleAlertIcon } from "lucide-react";
import { CopyButton } from "@/components/common/copy-button";

export function SecretCallout({
  label,
  value,
}: {
  label: string;
  value: string;
}) {
  return (
    <div className="space-y-1.5">
      <p className="text-xs text-muted-foreground">{label}</p>
      <div className="flex items-center justify-between gap-2 rounded-md border bg-muted/30 px-3 py-2">
        <code className="font-mono text-xs break-all">{value}</code>
        <CopyButton value={value} />
      </div>
    </div>
  );
}

export function ShownOnceWarning({ what }: { what: string }) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-3 text-sm">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-sev-medium" />
      <p>
        This {what} is shown once. Copy it now; it cannot be retrieved later.
      </p>
    </div>
  );
}
