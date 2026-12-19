// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { IntentStage } from "@/client/types.gen";

export const INTENT_META: Record<
  IntentStage,
  { label: string; color: string; hint: string }
> = {
  recon: {
    label: "Recon",
    color: "var(--sev-low)",
    hint: "Looked around: scanning and discovery",
  },
  access: {
    label: "Access",
    color: "var(--sev-medium)",
    hint: "Took material from decoys: secrets, documents, credentials",
  },
  abuse: {
    label: "Abuse",
    color: "var(--sev-critical)",
    hint: "Used decoy material: credentials, bait tools, exploits, commands",
  },
};

export function IntentBadge({
  value,
  reasons,
}: {
  value: IntentStage | null | undefined;
  reasons?: string[];
}) {
  if (!value) return null;
  const meta = INTENT_META[value];
  const title = reasons?.length
    ? `${meta.hint}\n${reasons.join("\n")}`
    : meta.hint;
  return (
    <span
      className="inline-flex items-center rounded-sm border px-1.5 py-px text-[11px] font-medium"
      style={{ color: meta.color, borderColor: meta.color }}
      title={title}
    >
      {meta.label}
    </span>
  );
}
