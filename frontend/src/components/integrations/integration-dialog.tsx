// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import type {
  IntegrationConfigWritable,
  IntegrationRead,
  IntegrationType,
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
import {
  useCreateIntegration,
  useUpdateIntegration,
} from "@/hooks/use-integrations";
import { apiErrorMessage } from "@/lib/api";

const SECRET_MASK = "**********";
const SECRET_KEYS = new Set(["secret", "webhook_url", "token"]);

type FieldDef = {
  key: string;
  label: string;
  secret?: boolean;
  bool?: boolean;
  placeholder?: string;
};

export const INTEGRATION_META: Record<
  IntegrationType,
  { title: string; description: string; fields: FieldDef[] }
> = {
  webhook: {
    title: "Webhook",
    description: "Signed JSON POST (HMAC-SHA256) to any endpoint.",
    fields: [
      {
        key: "url",
        label: "URL",
        placeholder: "https://hooks.tessiva.internal/services/decoy-alerts",
      },
      { key: "secret", label: "Signing secret", secret: true },
    ],
  },
  slack: {
    title: "Slack",
    description: "Post alerts to a Slack channel through an incoming webhook.",
    fields: [
      {
        key: "webhook_url",
        label: "Webhook URL",
        secret: true,
        placeholder: "https://hooks.slack.com/services/...",
      },
    ],
  },
  splunk_hec: {
    title: "Splunk HEC",
    description: "Send events to a Splunk HTTP Event Collector.",
    fields: [
      {
        key: "url",
        label: "HEC URL",
        placeholder:
          "https://splunk-hec.tessiva.internal:8088/services/collector",
      },
      { key: "token", label: "HEC token", secret: true },
      { key: "index", label: "Index" },
      { key: "verify_tls", label: "Verify TLS", bool: true },
    ],
  },
  syslog: {
    title: "Syslog",
    description: "RFC 5424 syslog with an OCSF JSON payload.",
    fields: [
      { key: "host", label: "Host", placeholder: "syslog-01.tessiva.internal" },
      { key: "port", label: "Port", placeholder: "514" },
      { key: "transport", label: "Transport (tcp or udp)", placeholder: "udp" },
    ],
  },
};

type FormState = Record<string, string | boolean>;

// The API masks stored secrets and treats the mask on write as "keep the
// stored value". A blank secret input on edit therefore sends the mask, but
// only when a secret is actually stored (otherwise the mask would be saved).
function buildConfig(
  type: IntegrationType,
  f: FormState,
  existing: IntegrationRead | null,
): IntegrationConfigWritable {
  const s = (k: string) => String(f[k] ?? "");
  const prev = (existing?.config ?? {}) as Record<string, unknown>;
  const secret = (k: string) => {
    if (s(k)) return s(k);
    return existing && prev[k] ? SECRET_MASK : "";
  };
  // Keep fields the form does not edit (headers, source, app_name, ...).
  const keep: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(prev)) {
    if (k !== "type" && !SECRET_KEYS.has(k)) keep[k] = v;
  }
  switch (type) {
    case "webhook":
      return {
        ...keep,
        type,
        url: s("url"),
        secret: secret("secret") || null,
      } as IntegrationConfigWritable;
    case "slack":
      return { type, webhook_url: secret("webhook_url") };
    case "splunk_hec":
      return {
        ...keep,
        type,
        url: s("url"),
        token: secret("token"),
        index: s("index") || null,
        verify_tls: f.verify_tls !== false,
      } as IntegrationConfigWritable;
    case "syslog":
      return {
        ...keep,
        type,
        host: s("host"),
        port: Number(s("port") || 514),
        transport: s("transport") === "tcp" ? "tcp" : "udp",
      } as IntegrationConfigWritable;
  }
}

export function IntegrationDialog({
  workspaceId,
  type,
  existing,
  open,
  onOpenChange,
}: {
  workspaceId: string;
  type: IntegrationType;
  existing: IntegrationRead | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const meta = INTEGRATION_META[type];
  const create = useCreateIntegration(workspaceId);
  const update = useUpdateIntegration(workspaceId);
  const [name, setName] = useState("");
  const [severity, setSeverity] = useState<Severity>("high");
  const [form, setForm] = useState<FormState>({});
  const [sendIocs, setSendIocs] = useState(false);
  const [iocConfidence, setIocConfidence] = useState(60);
  const [sendAiFindings, setSendAiFindings] = useState(false);
  const canSendIocs = type !== "slack";

  useEffect(() => {
    if (!open) return;
    setName(existing?.name ?? meta.title);
    setSeverity(existing?.min_severity ?? "high");
    setSendIocs(existing?.send_iocs ?? false);
    setIocConfidence(existing?.ioc_min_confidence ?? 60);
    setSendAiFindings(existing?.send_ai_findings ?? false);
    const init: FormState = { verify_tls: true };
    if (existing) {
      for (const [k, v] of Object.entries(existing.config)) {
        if (SECRET_KEYS.has(k)) continue;
        if (typeof v === "string" || typeof v === "number") init[k] = String(v);
        if (typeof v === "boolean") init[k] = v;
      }
    }
    setForm(init);
  }, [open, existing, meta.title]);

  const pending = create.isPending || update.isPending;

  function submit() {
    const config = buildConfig(type, form, existing);
    const done = {
      onSuccess: () => {
        toast.success("Integration saved");
        onOpenChange(false);
      },
      onError: (e: unknown) => toast.error(apiErrorMessage(e)),
    };
    const extras = {
      send_ai_findings: sendAiFindings,
      ...(canSendIocs
        ? { send_iocs: sendIocs, ioc_min_confidence: iocConfidence }
        : {}),
    };
    if (existing) {
      update.mutate(
        {
          id: existing.id,
          body: { name, config, min_severity: severity, ...extras },
        },
        done,
      );
    } else {
      create.mutate({ name, config, min_severity: severity, ...extras }, done);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="md">
        <DialogHeader>
          <DialogTitle>
            {existing ? "Configure" : "Add"} {meta.title}
          </DialogTitle>
          <DialogDescription>{meta.description}</DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="space-y-1.5">
            <Label htmlFor="int-name">Name</Label>
            <Input
              id="int-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          {meta.fields.map((f) =>
            f.bool ? (
              <div key={f.key} className="flex items-center gap-2">
                <Checkbox
                  id={`int-${f.key}`}
                  checked={form[f.key] !== false}
                  onCheckedChange={(c) =>
                    setForm({ ...form, [f.key]: c === true })
                  }
                />
                <Label htmlFor={`int-${f.key}`}>{f.label}</Label>
              </div>
            ) : (
              <div key={f.key} className="space-y-1.5">
                <Label htmlFor={`int-${f.key}`}>{f.label}</Label>
                <Input
                  id={`int-${f.key}`}
                  type={f.secret ? "password" : "text"}
                  placeholder={
                    f.secret && existing
                      ? "Leave blank to keep current"
                      : f.placeholder
                  }
                  value={String(form[f.key] ?? "")}
                  onChange={(e) =>
                    setForm({ ...form, [f.key]: e.target.value })
                  }
                />
              </div>
            ),
          )}
          <div className="space-y-1.5">
            <Label>Minimum severity</Label>
            <Select
              value={severity}
              onValueChange={(v) => setSeverity(v as Severity)}
            >
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="low">Low</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {canSendIocs ? (
            <div className="space-y-2 rounded-md border p-3">
              <div className="flex items-start gap-2">
                <Checkbox
                  id="int-send-iocs"
                  checked={sendIocs}
                  onCheckedChange={(c) => setSendIocs(c === true)}
                />
                <Label
                  htmlFor="int-send-iocs"
                  className="flex-col items-start gap-0.5"
                >
                  Also push IOC changes
                  <span className="text-xs font-normal text-muted-foreground">
                    New indicators, revocations and restores, sent in batches
                    about every minute. Only changes after enabling; use TAXII
                    or the export for the backlog.
                  </span>
                </Label>
              </div>
              {sendIocs ? (
                <div className="flex items-center gap-2">
                  <Label htmlFor="int-ioc-confidence" className="text-xs">
                    Minimum confidence
                  </Label>
                  <Input
                    id="int-ioc-confidence"
                    type="number"
                    min={0}
                    max={100}
                    className="w-24"
                    value={iocConfidence}
                    onChange={(e) => setIocConfidence(Number(e.target.value))}
                  />
                </div>
              ) : null}
            </div>
          ) : null}
          <div className="flex items-start gap-2 rounded-md border p-3">
            <Checkbox
              id="int-send-ai-findings"
              checked={sendAiFindings}
              onCheckedChange={(c) => setSendAiFindings(c === true)}
            />
            <Label
              htmlFor="int-send-ai-findings"
              className="flex-col items-start gap-0.5"
            >
              Also send AI findings
              <span className="text-xs font-normal text-muted-foreground">
                One of your internal AI agents obeyed a planted lure (event
                ai_finding.created), for the team that owns the agent. Only
                findings created after enabling.
              </span>
            </Label>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button size="sm" onClick={submit} disabled={!name || pending}>
            {pending ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
