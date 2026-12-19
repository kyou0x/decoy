// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import type { KnownActorRead, KnownActorSaved } from "@/client/types.gen";
import {
  AttestationKeyDialog,
  lines,
} from "@/components/known-actors/known-actor-dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useSaveKnownActor } from "@/hooks/use-known-actors";
import { apiErrorMessage } from "@/lib/api";

/** How an internal agent is recognized, as short chips. */
export function agentIdentity(a: KnownActorRead): string[] {
  const m = a.match;
  const out: string[] = [];
  if (m.cidrs?.length) out.push(m.cidrs.join(", "));
  if (m.user_agents?.length) out.push(`UA: ${m.user_agents.join(", ")}`);
  if (m.mcp_clients?.length) out.push(`MCP: ${m.mcp_clients.join(", ")}`);
  if (m.ja4h?.length) out.push(`JA4H: ${m.ja4h.length}`);
  if (m.attestation) {
    out.push(
      a.attestation_key_id
        ? `attested (kid ${a.attestation_key_id})`
        : "attested",
    );
  }
  return out;
}

/** Create (`agent` null) or edit an internal AI agent: a known actor with the
 * `internal_agent` policy. Shows a new attestation key once. */
export function InternalAgentDialog({
  workspaceId,
  open,
  agent,
  onOpenChange,
}: {
  workspaceId: string;
  open: boolean;
  agent: KnownActorRead | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [name, setName] = useState("");
  const [team, setTeam] = useState("");
  const [description, setDescription] = useState("");
  const [cidrs, setCidrs] = useState("");
  const [userAgents, setUserAgents] = useState("");
  const [mcpClients, setMcpClients] = useState("");
  const [attestation, setAttestation] = useState(false);
  const [saved, setSaved] = useState<KnownActorSaved | null>(null);
  const save = useSaveKnownActor(workspaceId);

  useEffect(() => {
    if (!open) return;
    const m = agent?.match;
    setName(agent?.name ?? "");
    setTeam(agent?.team ?? "");
    setDescription(agent?.description ?? "");
    setCidrs((m?.cidrs ?? []).join("\n"));
    setUserAgents((m?.user_agents ?? []).join("\n"));
    setMcpClients((m?.mcp_clients ?? []).join("\n"));
    setAttestation(m?.attestation ?? false);
    setSaved(null);
  }, [open, agent]);

  function submit() {
    const body = {
      name,
      team,
      description,
      policy: "internal_agent" as const,
      match: {
        cidrs: lines(cidrs),
        user_agents: lines(userAgents),
        mcp_clients: lines(mcpClients),
        ja4h: agent?.match.ja4h ?? [],
        attestation,
        time_window: agent?.match.time_window ?? null,
      },
    };
    save.mutate(agent ? { id: agent.id, body } : { id: null, body }, {
      onSuccess: (res) => {
        toast.success(
          agent ? "Internal agent updated" : "Internal agent added",
        );
        if (res.attestation_secret) setSaved(res);
        else onOpenChange(false);
      },
      onError: (e) => toast.error(apiErrorMessage(e)),
    });
  }

  if (saved) {
    return (
      <AttestationKeyDialog
        open={open}
        saved={saved}
        onOpenChange={onOpenChange}
      />
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>
            {agent ? "Edit internal agent" : "New internal agent"}
          </DialogTitle>
          <DialogDescription>
            One of your own AI agents. When it obeys a planted lure, Decoy opens
            an AI finding for the owning team instead of paging the SOC; its
            alerts are capped at low. Using a decoy credential, bait tool or
            exploit still alerts at full severity.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="ia-name">Name</Label>
              <Input
                id="ia-name"
                placeholder="support-rag-bot"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ia-team">Owning team</Label>
              <Input
                id="ia-team"
                placeholder="AI platform"
                value={team}
                onChange={(e) => setTeam(e.target.value)}
              />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ia-description">Description</Label>
            <Input
              id="ia-description"
              placeholder="What the agent does and what it can read"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="ia-cidrs">Source networks</Label>
              <Textarea
                id="ia-cidrs"
                className="font-mono text-xs"
                rows={4}
                placeholder={"10.40.0.0/24\n2001:db8::10"}
                value={cidrs}
                onChange={(e) => setCidrs(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ia-uas">User agent contains</Label>
              <Textarea
                id="ia-uas"
                className="font-mono text-xs"
                rows={4}
                placeholder="support-rag-bot/"
                value={userAgents}
                onChange={(e) => setUserAgents(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ia-mcp">MCP client name contains</Label>
              <Textarea
                id="ia-mcp"
                className="font-mono text-xs"
                rows={4}
                placeholder="support-agent"
                value={mcpClients}
                onChange={(e) => setMcpClients(e.target.value)}
              />
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            One entry per line. Every event of a session must meet every filled
            box. MCP client names are checked on MCP requests only.
          </p>
          <div className="flex items-start gap-2">
            <Checkbox
              id="ia-attest"
              checked={attestation}
              onCheckedChange={(v) => setAttestation(v === true)}
            />
            <Label htmlFor="ia-attest" className="flex-col items-start gap-0.5">
              Require gateway attestation
              <span className="text-xs font-normal text-muted-foreground">
                Every HTTP and MCP request must carry a valid
                X-Decoy-Attestation HMAC, for example added by your MCP gateway.
                The key id identifies this agent; the key is shown once.
              </span>
            </Label>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button size="sm" onClick={submit} disabled={save.isPending}>
            {save.isPending ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
