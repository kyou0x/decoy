// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import type {
  ActorPolicy,
  KnownActorMatch,
  KnownActorRead,
  KnownActorSaved,
  KnownActorSimulation,
} from "@/client/types.gen";
import {
  SecretCallout,
  ShownOnceWarning,
} from "@/components/common/secret-callout";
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
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import {
  useSaveKnownActor,
  useSimulateKnownActor,
} from "@/hooks/use-known-actors";
import { apiErrorMessage } from "@/lib/api";

export const POLICY_META: Record<ActorPolicy, { label: string; hint: string }> =
  {
    suppress: {
      label: "Suppress",
      hint: "Alerts are kept as suppressed and not notified",
    },
    downgrade: {
      label: "Downgrade",
      hint: "Alerts are lowered to low severity",
    },
    tag: { label: "Tag", hint: "Alerts are unchanged and name the actor" },
    internal_agent: {
      label: "Internal agent",
      hint: "Alerts are capped at low; obeyed lures become AI findings",
    },
  };

/** Policies offered for known actors; internal agents have their own page. */
const ACTOR_POLICIES: ActorPolicy[] = ["suppress", "downgrade", "tag"];

const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

/** Non-empty trimmed lines of a textarea (one list entry per line). */
export function lines(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.trim())
    .filter(Boolean);
}

/** Create (`actor` null) or edit a known actor; shows a new attestation key once. */
export function KnownActorDialog({
  workspaceId,
  open,
  actor,
  onOpenChange,
}: {
  workspaceId: string;
  open: boolean;
  actor: KnownActorRead | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [policy, setPolicy] = useState<ActorPolicy>("downgrade");
  const [cidrs, setCidrs] = useState("");
  const [userAgents, setUserAgents] = useState("");
  const [ja4h, setJa4h] = useState("");
  const [attestation, setAttestation] = useState(false);
  const [windowOn, setWindowOn] = useState(false);
  const [days, setDays] = useState<number[]>([0, 1, 2, 3, 4]);
  const [start, setStart] = useState("00:00");
  const [end, setEnd] = useState("00:00");
  const [expires, setExpires] = useState("");
  const [saved, setSaved] = useState<KnownActorSaved | null>(null);
  const save = useSaveKnownActor(workspaceId);
  const simulate = useSimulateKnownActor(workspaceId);

  useEffect(() => {
    if (!open) return;
    const m = actor?.match;
    setName(actor?.name ?? "");
    setDescription(actor?.description ?? "");
    setPolicy(actor?.policy ?? "downgrade");
    setCidrs((m?.cidrs ?? []).join("\n"));
    setUserAgents((m?.user_agents ?? []).join("\n"));
    setJa4h((m?.ja4h ?? []).join("\n"));
    setAttestation(m?.attestation ?? false);
    setWindowOn(Boolean(m?.time_window));
    setDays(m?.time_window?.days ?? [0, 1, 2, 3, 4]);
    setStart(m?.time_window?.start ?? "00:00");
    setEnd(m?.time_window?.end ?? "00:00");
    setExpires(actor?.expires_at ? actor.expires_at.slice(0, 10) : "");
    setSaved(null);
    simulate.reset();
  }, [open, actor, simulate.reset]);

  function currentMatch(): KnownActorMatch {
    return {
      cidrs: lines(cidrs),
      user_agents: lines(userAgents),
      ja4h: lines(ja4h),
      mcp_clients: actor?.match.mcp_clients ?? [],
      attestation,
      time_window: windowOn ? { days, start, end } : null,
    };
  }

  function preview() {
    simulate.mutate(
      {
        policy,
        match: currentMatch(),
        actor_id: actor?.id ?? null,
        days: 7,
      },
      { onError: (e) => toast.error(apiErrorMessage(e)) },
    );
  }

  function submit() {
    const match = currentMatch();
    const body = {
      name,
      description,
      policy,
      match,
      expires_at: expires ? `${expires}T23:59:59Z` : null,
    };
    save.mutate(actor ? { id: actor.id, body } : { id: null, body }, {
      onSuccess: (res) => {
        toast.success(actor ? "Known actor updated" : "Known actor created");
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
            {actor ? "Edit known actor" : "New known actor"}
          </DialogTitle>
          <DialogDescription>
            A session matches when every one of its events meets every criterion
            set below. Sessions that use a decoy (credential, bait tool,
            exploit) always alert; the policy only tags them.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="ka-name">Name</Label>
              <Input
                id="ka-name"
                placeholder="Attack surface scanner"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Policy</Label>
              <Select
                value={policy}
                onValueChange={(v) => setPolicy(v as ActorPolicy)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ACTOR_POLICIES.map((p) => (
                    <SelectItem key={p} value={p}>
                      {POLICY_META[p].label}: {POLICY_META[p].hint}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ka-description">Description</Label>
            <Input
              id="ka-description"
              placeholder="Owner, ticket, why it is allowed"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="ka-cidrs">Source networks</Label>
              <Textarea
                id="ka-cidrs"
                className="font-mono text-xs"
                rows={4}
                placeholder={"10.20.0.0/16\n2001:db8::1"}
                value={cidrs}
                onChange={(e) => setCidrs(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ka-uas">User agent contains</Label>
              <Textarea
                id="ka-uas"
                className="font-mono text-xs"
                rows={4}
                placeholder="acme-asm/"
                value={userAgents}
                onChange={(e) => setUserAgents(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="ka-ja4h">JA4H fingerprints</Label>
              <Textarea
                id="ka-ja4h"
                className="font-mono text-xs"
                rows={4}
                value={ja4h}
                onChange={(e) => setJa4h(e.target.value)}
              />
            </div>
          </div>
          <p className="text-xs text-muted-foreground">
            One entry per line. Inside a box any entry may match; every box that
            is filled in must match.
          </p>
          <div className="flex items-start gap-2">
            <Checkbox
              id="ka-attest"
              checked={attestation}
              onCheckedChange={(v) => setAttestation(v === true)}
            />
            <Label htmlFor="ka-attest" className="flex-col items-start gap-0.5">
              Require an attestation header
              <span className="text-xs font-normal text-muted-foreground">
                Every HTTP and MCP request must carry a valid
                X-Decoy-Attestation HMAC. A key is generated and shown once.
              </span>
            </Label>
          </div>
          <div className="space-y-2 rounded-md border p-3">
            <div className="flex items-center gap-2">
              <Checkbox
                id="ka-window"
                checked={windowOn}
                onCheckedChange={(v) => setWindowOn(v === true)}
              />
              <Label htmlFor="ka-window">
                Only during a weekly window (UTC)
              </Label>
            </div>
            {windowOn ? (
              <div className="flex flex-wrap items-center gap-3">
                {DAYS.map((d, i) => (
                  <div key={d} className="flex items-center gap-1">
                    <Checkbox
                      id={`ka-day-${i}`}
                      checked={days.includes(i)}
                      onCheckedChange={(v) =>
                        setDays((cur) =>
                          v === true
                            ? [...cur, i].sort()
                            : cur.filter((x) => x !== i),
                        )
                      }
                    />
                    <Label htmlFor={`ka-day-${i}`} className="text-xs">
                      {d}
                    </Label>
                  </div>
                ))}
                <Input
                  type="time"
                  aria-label="Window start (UTC)"
                  className="w-28"
                  value={start}
                  onChange={(e) => setStart(e.target.value)}
                />
                <span className="text-xs text-muted-foreground">to</span>
                <Input
                  type="time"
                  aria-label="Window end (UTC)"
                  className="w-28"
                  value={end}
                  onChange={(e) => setEnd(e.target.value)}
                />
              </div>
            ) : null}
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ka-expires">Expires (optional)</Label>
            <Input
              id="ka-expires"
              type="date"
              className="w-44"
              value={expires}
              onChange={(e) => setExpires(e.target.value)}
            />
          </div>
        </DialogBody>
        {simulate.data ? <SimulationSummary result={simulate.data} /> : null}
        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            className="mr-auto"
            onClick={preview}
            disabled={simulate.isPending}
          >
            {simulate.isPending ? "Checking..." : "Preview last 7 days"}
          </Button>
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

function SimulationSummary({ result }: { result: KnownActorSimulation }) {
  const parts = [
    result.alerts_suppressed ? `${result.alerts_suppressed} suppressed` : null,
    result.alerts_downgraded ? `${result.alerts_downgraded} downgraded` : null,
    result.alerts_tagged ? `${result.alerts_tagged} tagged` : null,
  ].filter(Boolean);
  return (
    <div className="mx-6 mb-2 space-y-1 rounded-md border bg-muted/30 p-3 text-xs">
      <p className="font-medium">
        Matches {result.sessions_matched} of {result.sessions_scanned} sessions
        from the last 7 days{result.truncated ? " (newest only)" : ""}.
      </p>
      <p className="text-muted-foreground">
        Alerts: {parts.length ? parts.join(", ") : "none affected"}.
        {result.alerts_protected
          ? ` ${result.alerts_protected} kept as they are because the session used a decoy.`
          : ""}
      </p>
      {result.sessions.length ? (
        <p className="font-mono text-muted-foreground">
          {result.sessions
            .slice(0, 5)
            .map((s) => s.src_ips.join(","))
            .join("  ")}
        </p>
      ) : null}
    </div>
  );
}

/** Shows a new attestation key and how to send the header. */
export function AttestationKeyDialog({
  open,
  saved,
  onOpenChange,
}: {
  open: boolean;
  saved: KnownActorSaved;
  onOpenChange: (open: boolean) => void;
}) {
  const kid = saved.known_actor.attestation_key_id ?? "";
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="lg">
        <DialogHeader>
          <DialogTitle>
            Attestation key for {saved.known_actor.name}
          </DialogTitle>
          <DialogDescription>
            Configure the automation (or the MCP gateway in front of an internal
            agent) to sign each request with this key. See docs/precision.md and
            docs/internal-agents.md for client examples.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <ShownOnceWarning what="key" />
          <SecretCallout label="Key id (kid)" value={kid} />
          <SecretCallout
            label="Secret"
            value={saved.attestation_secret ?? ""}
          />
          <pre className="overflow-x-auto rounded-md border bg-muted/30 p-3 font-mono text-xs">
            {`X-Decoy-Attestation: v1;kid=${kid};ts=<unix seconds>;sig=<hex>
sig = HMAC-SHA256(secret, "v1\\n<ts>\\n<METHOD>\\n<host>\\n<path>")`}
          </pre>
        </DialogBody>
        <DialogFooter>
          <Button size="sm" onClick={() => onOpenChange(false)}>
            Done
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
