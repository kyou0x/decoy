// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export const SINCE_OPTIONS = {
  any: { label: "Any time", ms: 0 },
  "24h": { label: "Last 24h", ms: 86_400_000 },
  "7d": { label: "Last 7 days", ms: 7 * 86_400_000 },
  "30d": { label: "Last 30 days", ms: 30 * 86_400_000 },
} as const;
export type SinceKey = keyof typeof SINCE_OPTIONS;

export function sinceToIso(key: SinceKey): string | undefined {
  const ms = SINCE_OPTIONS[key].ms;
  return ms ? new Date(Date.now() - ms).toISOString() : undefined;
}

export function SinceSelect({
  value,
  onChange,
}: {
  value: SinceKey;
  onChange: (v: SinceKey) => void;
}) {
  return (
    <Select value={value} onValueChange={(v) => onChange(v as SinceKey)}>
      <SelectTrigger className="w-36">
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {(Object.keys(SINCE_OPTIONS) as SinceKey[]).map((k) => (
          <SelectItem key={k} value={k}>
            {SINCE_OPTIONS[k].label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
