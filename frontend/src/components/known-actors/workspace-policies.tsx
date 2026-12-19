// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { toast } from "sonner";
import type {
  ActorPolicy,
  AlertScope,
  PrecisionSettings,
} from "@/client/types.gen";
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

const SCOPES: { value: AlertScope; label: string }[] = [
  { value: "all", label: "All detections: every rule and score alerts" },
  {
    value: "ai_only",
    label:
      "AI agents only: alert only on definitive AI evidence (obeyed lures, self-disclosure, honeytoken handoff)",
  },
];

const NOISE_RETENTION: { value: string; label: string }[] = [
  { value: OFF, label: "Keep them" },
  { value: "24", label: "Delete after 24 hours" },
  { value: "72", label: "Delete after 3 days" },
  { value: "168", label: "Delete after 7 days" },
  { value: "720", label: "Delete after 30 days" },
];

const ROWS: {
  key: "noise_policy" | "exempt_policy";
  label: string;
  hint: string;
}[] = [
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
  const save = (body: Partial<PrecisionSettings>, label: string) =>
    update.mutate(body, {
      onSuccess: () => toast.success(`${label} saved`),
      onError: (e) => toast.error(apiErrorMessage(e)),
    });
  const retention =
    data.noise_retention_hours == null
      ? OFF
      : String(data.noise_retention_hours);
  return (
    <div className="grid gap-4 rounded-md border p-4 sm:grid-cols-2">
      <div className="space-y-1.5">
        <Label htmlFor="alert-scope">Alert scope</Label>
        <Select
          value={data.alert_scope ?? "all"}
          onValueChange={(v) =>
            save({ alert_scope: v as AlertScope }, "Alert scope")
          }
        >
          <SelectTrigger id="alert-scope" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {SCOPES.map((s) => (
              <SelectItem key={s.value} value={s.value}>
                {s.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-xs text-muted-foreground">
          With AI agents only, scanners and scripts are kept as sessions but
          raise no alerts and no IOCs.
        </p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor="noise-retention">Sessions without alerts</Label>
        <Select
          value={
            NOISE_RETENTION.some((r) => r.value === retention)
              ? retention
              : OFF
          }
          disabled={data.alert_scope !== "ai_only"}
          onValueChange={(v) =>
            save(
              { noise_retention_hours: v === OFF ? null : Number(v) },
              "Noise retention",
            )
          }
        >
          <SelectTrigger id="noise-retention" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {NOISE_RETENTION.map((r) => (
              <SelectItem key={r.value} value={r.value}>
                {r.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-xs text-muted-foreground">
          AI agents only: closed sessions that never alerted are deleted after
          this time, so scanner traffic does not pile up.
        </p>
      </div>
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
