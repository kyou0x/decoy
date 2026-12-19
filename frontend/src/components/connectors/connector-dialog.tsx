// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import type {
  ActionMode,
  ConnectorKind,
  ConnectorRead,
  Severity,
} from "@/client/types.gen";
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
import { useSaveConnector } from "@/hooks/use-connectors";
import { apiErrorMessage } from "@/lib/api";

export const MODE_META: Record<ActionMode, { label: string; hint: string }> = {
  dry_run: { label: "Dry run", hint: "record what would be sent" },
  approve: { label: "Approve", hint: "a person approves each action" },
  auto: { label: "Automatic", hint: "needs the workspace allowlist" },
};

type Prop = {
  type?: string;
  format?: string;
  default?: unknown;
  description?: string;
  title?: string;
  anyOf?: { type?: string; format?: string }[];
};

type Field = {
  name: string;
  label: string;
  kind: "string" | "integer" | "boolean";
  secret: boolean;
  required: boolean;
  hint?: string;
  initial: unknown;
};

/** Config fields from the connector's JSON Schema (strings, integers, booleans). */
function fieldsOf(kind: ConnectorKind): Field[] {
  const schema = kind.config_schema as {
    properties?: Record<string, Prop>;
    required?: string[];
  };
  return Object.entries(schema.properties ?? {}).map(([name, p]) => {
    const variant = p.type ? p : (p.anyOf ?? []).find((v) => v.type !== "null");
    const t = variant?.type;
    return {
      name,
      label: p.title ?? name,
      kind:
        t === "integer" ? "integer" : t === "boolean" ? "boolean" : "string",
      secret: variant?.format === "password",
      required: (schema.required ?? []).includes(name),
      hint: p.description,
      initial: p.default,
    };
  });
}

export function ConnectorDialog({
  workspaceId,
  kind,
  existing,
  open,
  onOpenChange,
}: {
  workspaceId: string;
  kind: ConnectorKind | null;
  existing: ConnectorRead | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const save = useSaveConnector(workspaceId);
  const [name, setName] = useState("");
  const [values, setValues] = useState<Record<string, string | boolean>>({});
  const [mode, setMode] = useState<ActionMode>("dry_run");
  const [severity, setSeverity] = useState<Severity>("high");
  const [quota, setQuota] = useState(500);
  const fields = kind ? fieldsOf(kind) : [];
  const acts =
    (kind?.share_actions.length ?? 0) + (kind?.respond_actions.length ?? 0) > 0;

  useEffect(() => {
    if (!open || !kind) return;
    setName(existing?.name ?? kind.name);
    setMode(existing?.mode ?? "dry_run");
    setSeverity(existing?.min_severity ?? "high");
    setQuota(existing?.daily_quota ?? 500);
    const init: Record<string, string | boolean> = {};
    for (const f of fieldsOf(kind)) {
      const v = existing ? existing.config[f.name] : f.initial;
      if (f.kind === "boolean") init[f.name] = v === true;
      else init[f.name] = v === undefined || v === null ? "" : String(v);
    }
    setValues(init);
  }, [open, kind, existing]);

  function submit() {
    if (!kind) return;
    const config: Record<string, unknown> = {};
    for (const f of fields) {
      const v = values[f.name];
      if (f.kind === "boolean") config[f.name] = v === true;
      else if (v === "" || v === undefined) continue;
      else config[f.name] = f.kind === "integer" ? Number(v) : v;
    }
    const body = {
      name,
      config,
      mode,
      min_severity: severity,
      daily_quota: quota,
    };
    save.mutate(
      existing
        ? { id: existing.id, body }
        : { id: null, body: { ...body, kind: kind.key } },
      {
        onSuccess: () => {
          toast.success(existing ? "Connector updated" : "Connector added");
          onOpenChange(false);
        },
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>
            {existing ? "Configure" : "Add"} {kind?.name}
          </DialogTitle>
          <DialogDescription>
            {kind?.terms || kind?.description}
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-1.5">
            <Label htmlFor="conn-name">Name</Label>
            <Input
              id="conn-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          {fields.map((f) =>
            f.kind === "boolean" ? (
              <div key={f.name} className="flex items-center gap-2">
                <Checkbox
                  id={`conn-${f.name}`}
                  checked={values[f.name] === true}
                  onCheckedChange={(c) =>
                    setValues({ ...values, [f.name]: c === true })
                  }
                />
                <Label htmlFor={`conn-${f.name}`}>{f.label}</Label>
              </div>
            ) : (
              <div key={f.name} className="space-y-1.5">
                <Label htmlFor={`conn-${f.name}`}>
                  {f.label}
                  {f.required ? "" : " (optional)"}
                </Label>
                <Input
                  id={`conn-${f.name}`}
                  type={
                    f.secret
                      ? "password"
                      : f.kind === "integer"
                        ? "number"
                        : "text"
                  }
                  placeholder={
                    f.secret && existing
                      ? "Leave as is to keep current"
                      : undefined
                  }
                  value={String(values[f.name] ?? "")}
                  onChange={(e) =>
                    setValues({ ...values, [f.name]: e.target.value })
                  }
                />
                {f.hint ? (
                  <p className="text-xs text-muted-foreground">{f.hint}</p>
                ) : null}
              </div>
            ),
          )}
          {acts ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>Actions</Label>
                <Select
                  value={mode}
                  onValueChange={(v) => setMode(v as ActionMode)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(Object.keys(MODE_META) as ActionMode[]).map((m) => (
                      <SelectItem key={m} value={m}>
                        {MODE_META[m].label}: {MODE_META[m].hint}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>On alerts from</Label>
                <Select
                  value={severity}
                  onValueChange={(v) => setSeverity(v as Severity)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="medium">Medium</SelectItem>
                    <SelectItem value="high">High</SelectItem>
                    <SelectItem value="critical">Critical</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
          ) : null}
          <div className="space-y-1.5">
            <Label htmlFor="conn-quota">Daily quota (external calls)</Label>
            <Input
              id="conn-quota"
              type="number"
              min={1}
              className="w-32"
              value={quota}
              onChange={(e) => setQuota(Number(e.target.value))}
            />
          </div>
        </DialogBody>
        <DialogFooter>
          <Button size="sm" onClick={submit} disabled={!name || save.isPending}>
            {save.isPending ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
