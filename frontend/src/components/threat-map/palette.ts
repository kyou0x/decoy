// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { Classification, Severity } from "@/client/types.gen";

// three.js cannot read CSS variables, so the globe uses literal colors that
// mirror the --cls-* and --sev-* tokens.
export const CLS_HEX: Record<Classification, string> = {
  ai_agent: "#a78bfa",
  script: "#fbbf24",
  human: "#22d3ee",
  unknown: "#8b93a5",
  background_noise: "#5b6475",
};

export const SEV_HEX: Record<Severity, string> = {
  low: "#8a97ab",
  medium: "#fbbf24",
  high: "#fb923c",
  critical: "#f87171",
};

export function hexAlpha(hex: string, a: number): string {
  const n = Number.parseInt(hex.slice(1), 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
}
