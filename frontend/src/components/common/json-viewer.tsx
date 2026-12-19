// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { CopyButton } from "@/components/common/copy-button";

export function JsonViewer({
  value,
  maxHeight = "28rem",
}: {
  value: unknown;
  maxHeight?: string;
}) {
  const text = JSON.stringify(value, null, 2);
  return (
    <div className="relative rounded-md border bg-muted/30">
      <div className="absolute top-1 right-1">
        <CopyButton value={text} label="Copy JSON" />
      </div>
      <pre
        className="overflow-auto p-3 font-mono text-xs leading-relaxed"
        style={{ maxHeight }}
      >
        {text}
      </pre>
    </div>
  );
}
