// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { Classification, ThreatOrigin } from "@/client/types.gen";

/** Stable key of an origin: its ISO country code, or `unknown`. */
export function originKey(o: Pick<ThreatOrigin, "country">): string {
  return o.country ?? "unknown";
}

const CLASS_PRIORITY: Classification[] = [
  "ai_agent",
  "human",
  "script",
  "unknown",
  "background_noise",
];

/** Most frequent session class of an origin (`unknown` when it has no session yet). */
export function dominantClass(o: ThreatOrigin): Classification {
  let best: Classification = "unknown";
  let n = 0;
  for (const c of CLASS_PRIORITY) {
    const v = o.by_classification[c] ?? 0;
    if (v > n) {
      best = c;
      n = v;
    }
  }
  return best;
}

export function originName(o: Pick<ThreatOrigin, "country" | "country_name">) {
  return o.country_name ?? o.country ?? "Unknown origin";
}

/** Escape text before it goes into the globe's HTML tooltips and labels. */
export function esc(s: string): string {
  return s.replace(
    /[&<>"']/g,
    (ch) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        ch
      ] ?? ch,
  );
}
