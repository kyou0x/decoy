// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { DownloadIcon, FingerprintIcon, RssIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import type {
  IocExportFormat,
  IocRead,
  IocState,
  IocType,
} from "@/client/types.gen";
import { IocTable } from "@/components/agents/ioc-table";
import {
  type SinceKey,
  SinceSelect,
  sinceToIso,
} from "@/components/agents/since-select";
import { CopyButton } from "@/components/common/copy-button";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { BlockFeedsCard } from "@/components/iocs/block-feeds-card";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useAgents } from "@/hooks/use-agents";
import { fetchIocExport, useIocs, useSetIocRevoked } from "@/hooks/use-iocs";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";
import { downloadText } from "@/lib/format";

const ANY = "any";

const IOC_TYPES: IocType[] = [
  "ipv4",
  "ipv6",
  "user_agent",
  "ja4",
  "ja4h",
  "lure_token",
  "honeytoken",
  "model_claim",
  "operator_claim",
  "objective",
  "tool_name",
  "url",
  "prompt_fragment",
];

const EXPORTS: Record<
  IocExportFormat,
  { label: string; file: string; mime: string }
> = {
  stix: {
    label: "STIX 2.1 (JSON)",
    file: "decoy-iocs.stix.json",
    mime: "application/json",
  },
  misp: {
    label: "MISP (JSON)",
    file: "decoy-iocs.misp.json",
    mime: "application/json",
  },
  csv: { label: "CSV", file: "decoy-iocs.csv", mime: "text/csv" },
};

function TaxiiCard({ workspaceId }: { workspaceId: string }) {
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const url = `${origin}/taxii2/api/collections/${workspaceId}/objects/`;
  return (
    <div className="space-y-2 rounded-md border p-4">
      <div className="flex items-center gap-2">
        <RssIcon className="size-4 text-muted-foreground" />
        <h3 className="text-sm font-medium">TAXII feed</h3>
      </div>
      <div className="flex items-center gap-2 rounded-md bg-muted px-3 py-2">
        <code className="min-w-0 flex-1 truncate font-mono text-xs">{url}</code>
        <CopyButton value={url} label="Copy TAXII URL" />
      </div>
      <p className="text-xs text-muted-foreground">
        TAXII 2.1 collection of this workspace's indicators. Clients
        authenticate with a workspace API key (create one in Settings, API
        keys).
      </p>
    </div>
  );
}

export default function IocsPage() {
  const workspaceId = useWorkspaceId();
  const [type, setType] = useState<string>(ANY);
  const [minConf, setMinConf] = useState<string>(ANY);
  const [since, setSince] = useState<SinceKey>("any");
  const [agentId, setAgentId] = useState<string>(ANY);
  const [state, setState] = useState<string>("active");
  const [exporting, setExporting] = useState(false);
  const [revoking, setRevoking] = useState<IocRead | null>(null);
  const [reason, setReason] = useState("");
  const setRevoked = useSetIocRevoked(workspaceId);
  const sinceIso = useMemo(() => sinceToIso(since), [since]);
  const filters = {
    type: type === ANY ? undefined : (type as IocType),
    minConfidence: minConf === ANY ? undefined : Number(minConf),
    since: sinceIso,
    agentId: agentId === ANY ? undefined : agentId,
    state: state === ANY ? undefined : (state as IocState),
  };

  function restore(ioc: IocRead) {
    setRevoked.mutate(
      { iocId: ioc.id, reason: null },
      {
        onSuccess: () => toast.success("IOC restored"),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  function confirmRevoke() {
    if (!revoking) return;
    setRevoked.mutate(
      { iocId: revoking.id, reason: reason.trim() },
      {
        onSuccess: () => {
          toast.success("IOC revoked");
          setRevoking(null);
        },
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }
  const iocs = useIocs(workspaceId, filters);
  const agents = useAgents(workspaceId);

  async function doExport(format: IocExportFormat) {
    setExporting(true);
    try {
      const body = await fetchIocExport(workspaceId, format, filters);
      const meta = EXPORTS[format];
      downloadText(meta.file, body, meta.mime);
    } catch (e) {
      toast.error(apiErrorMessage(e));
    } finally {
      setExporting(false);
    }
  }

  return (
    <PageBody wide>
      <PageHeader
        title="IOCs"
        description="Indicators of compromise extracted from agent and attacker activity on your decoys."
        actions={
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button size="sm" variant="outline" disabled={exporting}>
                <DownloadIcon /> {exporting ? "Exporting..." : "Export"}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {(Object.keys(EXPORTS) as IocExportFormat[]).map((f) => (
                <DropdownMenuItem key={f} onSelect={() => doExport(f)}>
                  {EXPORTS[f].label}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        }
      />
      <TaxiiCard workspaceId={workspaceId} />
      <BlockFeedsCard workspaceId={workspaceId} />
      <div className="flex flex-wrap items-center gap-2">
        <Select value={type} onValueChange={setType}>
          <SelectTrigger className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>All types</SelectItem>
            {IOC_TYPES.map((t) => (
              <SelectItem key={t} value={t}>
                {t}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={minConf} onValueChange={setMinConf}>
          <SelectTrigger className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>Any confidence</SelectItem>
            <SelectItem value="50">Confidence 50+</SelectItem>
            <SelectItem value="70">Confidence 70+</SelectItem>
            <SelectItem value="90">Confidence 90+</SelectItem>
          </SelectContent>
        </Select>
        <Select value={state} onValueChange={setState}>
          <SelectTrigger className="w-36" aria-label="State">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="active">Active</SelectItem>
            <SelectItem value="expired">Expired</SelectItem>
            <SelectItem value="revoked">Revoked</SelectItem>
            <SelectItem value={ANY}>Any state</SelectItem>
          </SelectContent>
        </Select>
        <SinceSelect value={since} onChange={setSince} />
        <Select value={agentId} onValueChange={setAgentId}>
          <SelectTrigger className="w-56">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ANY}>All agents</SelectItem>
            {agents.items.map((a) => (
              <SelectItem key={a.id} value={a.id}>
                {[a.claimed_provider, a.claimed_model]
                  .filter(Boolean)
                  .join(" / ") || a.fingerprint_key.slice(0, 12)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {iocs.isError ? (
        <ErrorState error={iocs.error} onRetry={() => iocs.refetch()} />
      ) : null}
      {iocs.isLoading ? <TableSkeleton /> : null}
      {!iocs.isLoading && !iocs.isError ? (
        <IocTable
          data={iocs.items}
          onRevoke={(ioc) => {
            setReason("");
            setRevoking(ioc);
          }}
          onRestore={restore}
          footer={
            <LoadMore
              hasNextPage={iocs.hasNextPage}
              isFetchingNextPage={iocs.isFetchingNextPage}
              fetchNextPage={() => iocs.fetchNextPage()}
            />
          }
          empty={
            <EmptyState
              icon={FingerprintIcon}
              title="No indicators yet"
              description="IOCs (IPs, JA4 hashes, lure tokens, honeytokens, agent claims) are extracted automatically from sessions. Deploy a decoy with lures enabled and they will show up here once something touches it."
            />
          }
        />
      ) : null}
      <Dialog
        open={revoking !== null}
        onOpenChange={(open) => {
          if (!open) setRevoking(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke this IOC?</DialogTitle>
            <DialogDescription>
              It leaves exports and block feeds, and TAXII consumers receive the
              indicator as revoked. New sightings keep it revoked.
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <p className="font-mono text-xs break-all">
              {revoking?.type}: {revoking?.value}
            </p>
            <div className="space-y-1.5">
              <Label htmlFor="revoke-reason">Reason</Label>
              <Textarea
                id="revoke-reason"
                rows={3}
                placeholder="False positive: our vulnerability scanner"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
            </div>
          </DialogBody>
          <DialogFooter>
            <Button
              variant="outline"
              size="sm"
              onClick={() => setRevoking(null)}
            >
              Cancel
            </Button>
            <Button
              size="sm"
              variant="destructive"
              disabled={!reason.trim() || setRevoked.isPending}
              onClick={confirmRevoke}
            >
              Revoke
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageBody>
  );
}
