// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { GlobeIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { ErrorState } from "@/components/common/error-state";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useDnsSettings, useUpdateDnsSettings } from "@/hooks/use-dns-settings";
import { apiErrorMessage } from "@/lib/api";

/** Workspace decoy zone for DNS canaries (`<canary_id>.<zone>`); empty = off. */
export function DnsZoneCard({
  workspaceId,
  canEdit,
}: {
  workspaceId: string;
  canEdit: boolean;
}) {
  const query = useDnsSettings(workspaceId);
  const save = useUpdateDnsSettings(workspaceId);
  const [zone, setZone] = useState("");

  useEffect(() => {
    if (query.data) setZone(query.data.zone ?? "");
  }, [query.data]);

  if (query.isError) {
    return <ErrorState error={query.error} onRetry={() => query.refetch()} />;
  }

  function submit() {
    save.mutate(
      { zone: zone.trim() },
      {
        onSuccess: (data) =>
          toast.success(
            data.zone ? `DNS canaries on ${data.zone}` : "DNS canaries off",
          ),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  const current = query.data?.zone ?? "";
  return (
    <div className="space-y-3 rounded-md border p-4">
      <div className="flex items-center gap-2">
        <GlobeIcon className="size-4 text-muted-foreground" />
        <h3 className="text-sm font-medium">DNS canaries</h3>
      </div>
      <p className="text-xs text-muted-foreground">
        Delegate a zone you own (NS records) to the DNS sensor. Decoy material
        then embeds <span className="font-mono">&lt;canary_id&gt;.zone</span>{" "}
        host names, and any lookup of one raises an alert. Answers are inert;
        leave empty to turn DNS canaries off.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-64 flex-1 space-y-1.5">
          <Label htmlFor="dns-zone">Decoy zone</Label>
          <Input
            id="dns-zone"
            value={zone}
            onChange={(e) => setZone(e.target.value)}
            placeholder="canary.example.com"
            className="font-mono"
            disabled={!canEdit || query.isLoading}
          />
        </div>
        <Button
          size="sm"
          onClick={submit}
          disabled={!canEdit || save.isPending || zone.trim() === current}
        >
          Save
        </Button>
      </div>
    </div>
  );
}
