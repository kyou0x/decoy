// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { useId } from "react";
import { cn } from "@/lib/utils";

/** Decoy mark: a decoy duck floating on a dashed waterline. */
export function DecoyLogo({ className }: { className?: string }) {
  const grad = `${useId()}-duck`;
  return (
    <svg
      viewBox="0 0 32 32"
      fill="none"
      aria-label="Decoy"
      role="img"
      className={cn("size-8", className)}
    >
      <defs>
        <linearGradient id={grad} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#f472b6" />
          <stop offset="1" stopColor="#8b5cf6" />
        </linearGradient>
      </defs>
      <path
        d="M6 19.5c0-1.4 1.1-2.5 2.5-2.5h8.2c-.9-1-1.4-2.3-1.4-3.7a5.3 5.3 0 0 1 10.3-1.7l3.4.9-3.3 1.3c-.3 1.3-1 2.4-2 3.2h.3c1.4 0 2.5 1.1 2.5 2.5 0 4.7-3.8 8-8.5 8h-3.5C9.8 27.5 6 24.2 6 19.5Z"
        fill={`url(#${grad})`}
      />
      <circle cx="20.4" cy="12.4" r="1.3" fill="#05070b" />
      <path
        d="M4 29.5h24"
        stroke="#f472b6"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeDasharray="3 2.5"
        opacity="0.7"
      />
    </svg>
  );
}
