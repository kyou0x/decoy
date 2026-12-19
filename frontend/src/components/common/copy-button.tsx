// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { CheckIcon, CopyIcon } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";

export function CopyButton({
  value,
  label,
  size = "icon-sm",
}: {
  value: string;
  label?: string;
  size?: "icon-sm" | "sm";
}) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  }
  return (
    <Button
      type="button"
      variant="ghost"
      size={size}
      onClick={copy}
      aria-label={label ?? "Copy"}
    >
      {copied ? <CheckIcon /> : <CopyIcon />}
      {size === "sm" ? (copied ? "Copied" : (label ?? "Copy")) : null}
    </Button>
  );
}
