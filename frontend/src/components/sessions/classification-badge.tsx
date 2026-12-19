// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import {
  CircleHelpIcon,
  MousePointerClickIcon,
  RadarIcon,
  TerminalIcon,
  UserIcon,
} from "lucide-react";
import type { Classification } from "@/client/types.gen";

export const CLASSIFICATION_META: Record<
  Classification,
  { label: string; color: string; icon: typeof UserIcon }
> = {
  human: { label: "Human", color: "var(--cls-human)", icon: UserIcon },
  script: { label: "Script", color: "var(--cls-script)", icon: TerminalIcon },
  ai_agent: {
    label: "AI agent",
    color: "var(--cls-agent)",
    icon: MousePointerClickIcon,
  },
  unknown: {
    label: "Unknown",
    color: "var(--cls-unknown)",
    icon: CircleHelpIcon,
  },
  background_noise: {
    label: "Background noise",
    color: "var(--cls-noise)",
    icon: RadarIcon,
  },
};

export function ClassificationBadge({
  value,
  showIcon = false,
}: {
  value: Classification;
  showIcon?: boolean;
}) {
  const meta = CLASSIFICATION_META[value];
  const Icon = meta.icon;
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium">
      {showIcon ? (
        <Icon className="size-3.5" style={{ color: meta.color }} />
      ) : (
        <span
          className="size-2 rounded-full"
          style={{ backgroundColor: meta.color }}
        />
      )}
      {meta.label}
    </span>
  );
}
