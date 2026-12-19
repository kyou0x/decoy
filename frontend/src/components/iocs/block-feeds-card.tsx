// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldBanIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { feedSettingsGet, feedSettingsPut } from "@/client";
import type { FeedKind, FeedSettings } from "@/client/types.gen";
import { CopyButton } from "@/components/common/copy-button";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { apiErrorMessage } from "@/lib/api";

const KINDS: { kind: FeedKind; label: string }[] = [
  { kind: "ip", label: "Addresses" },
  { kind: "domain", label: "Domains" },
  { kind: "url", label: "URLs" },
];

function useFeedSettings(workspaceId: string) {
  const qc = useQueryClient();
  const key = ["workspace", workspaceId, "feed-settings"];
  const query = useQuery({
    queryKey: key,
    queryFn: async (): Promise<FeedSettings> => {
      const { data } = await feedSettingsGet({
        path: { workspace_id: workspaceId },
        throwOnError: true,
      });
      return data;
    },
  });
  const save = useMutation({
    mutationFn: async (body: FeedSettings) => {
      const { data } = await feedSettingsPut({
        path: { workspace_id: workspaceId },
        body,
        throwOnError: true,
      });
      return data;
    },
    onSuccess: (data) => qc.setQueryData(key, data),
  });
  return { query, save };
}

/** Plain-text block lists (EDL) of active indicators, with a mandatory allowlist. */
export function BlockFeedsCard({ workspaceId }: { workspaceId: string }) {
  const { query, save } = useFeedSettings(workspaceId);
  const [enabled, setEnabled] = useState(false);
  const [allowlist, setAllowlist] = useState("");
  const [minConfidence, setMinConfidence] = useState(40);

  useEffect(() => {
    if (!query.data) return;
    setEnabled(query.data.enabled ?? false);
    setAllowlist((query.data.allowlist ?? []).join("\n"));
    setMinConfidence(query.data.min_confidence ?? 40);
  }, [query.data]);

  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const base = `${origin}/api/v1/workspaces/${workspaceId}/feeds`;

  function submit() {
    save.mutate(
      {
        enabled,
        allowlist: allowlist
          .split("\n")
          .map((l) => l.trim())
          .filter(Boolean),
        min_confidence: minConfidence,
        max_entries: query.data?.max_entries ?? 10000,
      },
      {
        onSuccess: () => toast.success("Block feed settings saved"),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <div className="space-y-3 rounded-md border p-4">
      <div className="flex items-center gap-2">
        <ShieldBanIcon className="size-4 text-muted-foreground" />
        <h3 className="text-sm font-medium">Block feeds</h3>
        <div className="ml-auto flex items-center gap-2">
          <Label htmlFor="feeds-enabled" className="text-xs">
            Enabled
          </Label>
          <Switch
            id="feeds-enabled"
            checked={enabled}
            onCheckedChange={setEnabled}
          />
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        Active indicators as plain-text lists for firewalls and proxies
        (external dynamic lists). Non-routable addresses, this install's hosts,
        known actors and revoked or expired indicators are never listed.
        Authenticate with a workspace API key as a Bearer token or as the Basic
        auth password.
      </p>
      <div className="grid gap-3 sm:grid-cols-[1fr_10rem]">
        <div className="space-y-1.5">
          <Label htmlFor="feeds-allowlist">
            Allowlist (required): your egress addresses, partners, CDNs
          </Label>
          <Textarea
            id="feeds-allowlist"
            className="font-mono text-xs"
            rows={4}
            placeholder={"203.0.113.0/24\npartner.example.com"}
            value={allowlist}
            onChange={(e) => setAllowlist(e.target.value)}
          />
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="feeds-confidence">Minimum confidence</Label>
          <Input
            id="feeds-confidence"
            type="number"
            min={0}
            max={100}
            value={minConfidence}
            onChange={(e) => setMinConfidence(Number(e.target.value))}
          />
        </div>
      </div>
      {query.data?.enabled ? (
        <div className="space-y-1.5">
          {KINDS.map(({ kind, label }) => (
            <div
              key={kind}
              className="flex items-center gap-2 rounded-md bg-muted px-3 py-1.5"
            >
              <span className="w-20 text-xs text-muted-foreground">
                {label}
              </span>
              <code className="min-w-0 flex-1 truncate font-mono text-xs">
                {`${base}/${kind}`}
              </code>
              <CopyButton
                value={`${base}/${kind}`}
                label={`Copy ${label} URL`}
              />
            </div>
          ))}
        </div>
      ) : null}
      <div className="flex justify-end">
        <Button size="sm" onClick={submit} disabled={save.isPending}>
          {save.isPending ? "Saving..." : "Save"}
        </Button>
      </div>
    </div>
  );
}
