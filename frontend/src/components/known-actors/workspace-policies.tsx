// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { toast } from "sonner";
import type { ActorPolicy, PrecisionSettings } from "@/client/types.gen";
import { POLICY_META } from "@/components/known-actors/known-actor-dialog";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  usePrecisionSettings,
  useUpdatePrecisionSettings,
} from "@/hooks/use-known-actors";
import { apiErrorMessage } from "@/lib/api";

const OFF = "off";

const ROWS: { key: keyof PrecisionSettings; label: string; hint: string }[] = [
  {
    key: "noise_policy",
    label: "Background noise",
    hint: "Internet research scanners (Censys, Shodan, ...) that stayed at recon.",
  },
  {
    key: "exempt_policy",
    label: "Lure-exempt clients",
    hint: "Sessions whose every request matched the lure exemptions in Settings.",
  },
];

/** Workspace-wide policies for sessions no known actor matched. */
export function WorkspacePolicies({ workspaceId }: { workspaceId: string }) {
  const settings = usePrecisionSettings(workspaceId);
  const update = useUpdatePrecisionSettings(workspaceId);
  if (!settings.data) return null;
  const data = settings.data;
  return (
    <div className="grid gap-4 rounded-md border p-4 sm:grid-cols-2">
      {ROWS.map((row) => (
        <div key={row.key} className="space-y-1.5">
          <Label htmlFor={`policy-${row.key}`}>{row.label}</Label>
          <Select
            value={data[row.key] ?? OFF}
            onValueChange={(v) =>
              update.mutate(
                { [row.key]: v === OFF ? null : (v as ActorPolicy) },
                {
                  onSuccess: () => toast.success(`${row.label} policy saved`),
                  onError: (e) => toast.error(apiErrorMessage(e)),
                },
              )
            }
          >
            <SelectTrigger id={`policy-${row.key}`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(POLICY_META) as ActorPolicy[]).map((p) => (
                <SelectItem key={p} value={p}>
                  {POLICY_META[p].label}: {POLICY_META[p].hint}
                </SelectItem>
              ))}
              <SelectItem value={OFF}>Off: alert normally</SelectItem>
            </SelectContent>
          </Select>
          <p className="text-xs text-muted-foreground">{row.hint}</p>
        </div>
      ))}
    </div>
  );
}
