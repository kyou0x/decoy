"use client";

import { ShieldCheckIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import type { LureLayer, LureSettingsRead } from "@/client/types.gen";
import { LAYER_META, LAYERS } from "@/components/agents/layer-pills";
import { ErrorState } from "@/components/common/error-state";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  useLureSettings,
  useUpdateLureSettings,
} from "@/hooks/use-lure-settings";
import { apiErrorMessage } from "@/lib/api";

const MIB = 1024 * 1024;

const IPV4_CIDR =
  /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)(\/(3[0-2]|[12]?\d))?$/;
const IPV6_CIDR = /^[0-9a-fA-F:]+(\/(12[0-8]|1[01]\d|\d?\d))?$/;

export function isValidCidr(v: string): boolean {
  if (IPV4_CIDR.test(v)) return true;
  return v.includes(":") && IPV6_CIDR.test(v);
}

function lines(v: string): string[] {
  return v
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function SafetyNote() {
  return (
    <Alert>
      <ShieldCheckIcon />
      <AlertTitle>Safety boundary</AlertTitle>
      <AlertDescription>
        Lures live only inside your own decoys. They may ask an agent to
        disclose information about itself, echo a token back to the same decoy
        host, use honeytoken credentials that point back to decoys, or keep
        reading decoy content. They never instruct an agent to run commands,
        read files, contact third parties, or attack anything. Exempt traffic
        always gets plain decoy content.
      </AlertDescription>
    </Alert>
  );
}

function Form({
  workspaceId,
  data,
  canEdit,
}: {
  workspaceId: string;
  data: LureSettingsRead;
  canEdit: boolean;
}) {
  const update = useUpdateLureSettings(workspaceId);
  const s = data.settings;
  const [layers, setLayers] = useState<Set<LureLayer>>(
    new Set(s.enabled_layers ?? []),
  );
  const [tarpitOn, setTarpitOn] = useState(s.tarpit?.enabled ?? true);
  const [mib, setMib] = useState(
    String(Math.round((s.tarpit?.max_bytes ?? 0) / MIB)),
  );
  const [mins, setMins] = useState(
    String(Math.round((s.tarpit?.max_seconds ?? 0) / 60)),
  );
  const [cidrs, setCidrs] = useState((s.exempt_cidrs ?? []).join("\n"));
  const [uas, setUas] = useState((s.exempt_user_agents ?? []).join("\n"));

  useEffect(() => {
    setLayers(new Set(data.settings.enabled_layers ?? []));
  }, [data]);

  const badCidrs = lines(cidrs).filter((c) => !isValidCidr(c));
  const mibN = Number(mib);
  const minsN = Number(mins);
  const capsOk =
    Number.isFinite(mibN) && mibN >= 0 && Number.isFinite(minsN) && minsN >= 0;
  const valid = badCidrs.length === 0 && capsOk;
  const env = data.env;

  function toggle(l: LureLayer, on: boolean) {
    setLayers((cur) => {
      const next = new Set(cur);
      if (on) next.add(l);
      else next.delete(l);
      return next;
    });
  }

  function save() {
    update.mutate(
      {
        enabled_layers: LAYERS.filter((l) => layers.has(l)),
        tarpit: {
          ...s.tarpit,
          enabled: tarpitOn,
          max_bytes: Math.round(mibN * MIB),
          max_seconds: Math.round(minsN * 60),
        },
        exempt_cidrs: lines(cidrs),
        exempt_user_agents: lines(uas),
      },
      {
        onSuccess: () => toast.success("Lure settings saved"),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <div className="space-y-6">
      {canEdit ? null : (
        <p className="text-sm text-muted-foreground">
          Read-only: only workspace admins can change lure settings.
        </p>
      )}
      <section className="space-y-3">
        <h4 className="text-sm font-medium">Lure layers</h4>
        <ul className="divide-y rounded-md border">
          {LAYERS.map((l) => (
            <li key={l} className="flex items-center gap-4 px-4 py-2.5">
              <span className="w-8 font-mono text-sm">{l}</span>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium">{LAYER_META[l].name}</p>
                <p className="text-xs text-muted-foreground">
                  {LAYER_META[l].goal}. Signal: {LAYER_META[l].signal}.
                </p>
              </div>
              <Switch
                aria-label={`Enable ${l}`}
                checked={layers.has(l)}
                disabled={!canEdit}
                onCheckedChange={(v) => toggle(l, v)}
              />
            </li>
          ))}
        </ul>
        <p className="text-xs text-muted-foreground">
          All layers off means decoys serve plain content with no lures.
        </p>
      </section>

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Tarpit (L4)</h4>
        <div className="flex items-center gap-3">
          <Switch
            id="tarpit-enabled"
            checked={tarpitOn}
            disabled={!canEdit}
            onCheckedChange={setTarpitOn}
          />
          <Label htmlFor="tarpit-enabled">Tarpit enabled</Label>
          {layers.has("L4") ? null : (
            <span className="text-xs text-muted-foreground">
              Served only when L4 is also enabled.
            </span>
          )}
        </div>
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="tarpit-mib">Max MiB per session</Label>
            <Input
              id="tarpit-mib"
              type="number"
              min={0}
              value={mib}
              disabled={!canEdit}
              onChange={(e) => setMib(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              Install ceiling: {Math.round(env.tarpit_max_bytes / MIB)} MiB. The
              lower value applies.
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="tarpit-min">Max minutes per session</Label>
            <Input
              id="tarpit-min"
              type="number"
              min={0}
              value={mins}
              disabled={!canEdit}
              onChange={(e) => setMins(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              Install ceiling: {Math.round(env.tarpit_max_seconds / 60)} min.
              The lower value applies.
            </p>
          </div>
        </div>
      </section>

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Exemptions</h4>
        <p className="text-xs text-muted-foreground">
          Matching requests get plain decoy content: no lures, no tarpit. They
          are still logged. These are added to the install-level lists.
        </p>
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="exempt-cidrs">Exempt CIDRs (one per line)</Label>
            <Textarea
              id="exempt-cidrs"
              rows={4}
              className="font-mono text-xs"
              placeholder="203.0.113.0/24"
              value={cidrs}
              disabled={!canEdit}
              onChange={(e) => setCidrs(e.target.value)}
            />
            {badCidrs.length > 0 ? (
              <p role="alert" className="text-xs text-destructive">
                Invalid CIDR: {badCidrs.join(", ")}
              </p>
            ) : null}
            {env.exempt_cidrs.length > 0 ? (
              <p className="text-xs text-muted-foreground">
                Also exempt from install config:{" "}
                <span className="font-mono">{env.exempt_cidrs.join(", ")}</span>
              </p>
            ) : null}
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="exempt-uas">
              Exempt user agents (substring, one per line)
            </Label>
            <Textarea
              id="exempt-uas"
              rows={4}
              className="font-mono text-xs"
              placeholder="MyScanner/1.0"
              value={uas}
              disabled={!canEdit}
              onChange={(e) => setUas(e.target.value)}
            />
            {env.exempt_user_agents.length > 0 ? (
              <p className="text-xs text-muted-foreground">
                Also exempt from install config:{" "}
                <span className="font-mono">
                  {env.exempt_user_agents.join(", ")}
                </span>
              </p>
            ) : null}
          </div>
        </div>
      </section>

      {canEdit ? (
        <Button size="sm" disabled={!valid || update.isPending} onClick={save}>
          {update.isPending ? "Saving..." : "Save lure settings"}
        </Button>
      ) : null}
    </div>
  );
}

export function LuresTab({
  workspaceId,
  canEdit,
}: {
  workspaceId: string;
  canEdit: boolean;
}) {
  const q = useLureSettings(workspaceId);
  return (
    <div className="space-y-6">
      <SafetyNote />
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.isLoading || !q.data ? (
        <TableSkeleton rows={4} />
      ) : (
        <Form
          key={q.dataUpdatedAt}
          workspaceId={workspaceId}
          data={q.data}
          canEdit={canEdit}
        />
      )}
    </div>
  );
}
