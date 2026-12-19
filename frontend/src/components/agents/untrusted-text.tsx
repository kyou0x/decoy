// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { ShieldQuestionIcon } from "lucide-react";

/** Self-reported text from an attacker agent. Always plain text, monospace. */
export function UntrustedText({
  children,
  className,
}: {
  children: string | null | undefined;
  className?: string;
}) {
  if (!children) {
    return <span className="text-muted-foreground">not disclosed</span>;
  }
  return (
    <span
      className={`font-mono text-sm break-words whitespace-pre-wrap ${className ?? ""}`}
    >
      {children}
    </span>
  );
}

export function UntrustedLabel() {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/50 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-700 dark:text-amber-400">
      <ShieldQuestionIcon className="size-3" />
      self-reported, untrusted
    </span>
  );
}
