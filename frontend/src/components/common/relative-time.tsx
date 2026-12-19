// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { absolute, relative } from "@/lib/format";

export function RelativeTime({ value }: { value: string | null | undefined }) {
  if (!value) return <span className="text-muted-foreground">never</span>;
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <span className="cursor-default text-muted-foreground">
          {relative(value)}
        </span>
      </TooltipTrigger>
      <TooltipContent>{absolute(value)}</TooltipContent>
    </Tooltip>
  );
}
