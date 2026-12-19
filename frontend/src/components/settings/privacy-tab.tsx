// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { EraserIcon, ScaleIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type {
  ErasureResult,
  ErasureSubjectKind,
  PrivacySettings,
  PseudonymizeMode,
  RetentionPolicy,
} from "@/client/types.gen";
import { ErrorState } from "@/components/common/error-state";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { isValidCidr } from "@/components/settings/lures-tab";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  useErase,
  useErasurePreview,
  usePrivacySettings,
  useUpdatePrivacySettings,
} from "@/hooks/use-privacy";
import { apiErrorMessage } from "@/lib/api";

type Days = { events: string; sessions: string; alerts: string };
type ClassKey = "employee" | "standard";

const RECOMMENDED: Days = { events: "30", sessions: "90", alerts: "90" };
const MAX_DAYS = 3650;

const MODES: { value: PseudonymizeMode; label: string; help: string }[] = [
  {
    value: "off",
    label: "Off",
    help: "Addresses and usernames are stored and shown as received.",
  },
  {
    value: "read",
    label: "For non-admins",
    help: "Stored as received. Viewers, analysts and API keys (exports, TAXII, MCP) see pseudonyms of internal addresses and usernames; admins see real values.",
  },
  {
    value: "ingest",
    label: "At ingest (irreversible)",
    help: "Internal identifiers are replaced before storage. Nobody, admins included, can see the real values afterwards, and known actors that match internal sources by CIDR stop matching.",
  },
];

const RESULT_ROWS: { key: keyof ErasureResult; label: string }[] = [
  { key: "events_deleted", label: "Events deleted" },
  { key: "sessions_deleted", label: "Sessions deleted" },
  { key: "sessions_redacted", label: "Session narratives cleared" },
  { key: "alerts_deleted", label: "Alerts deleted" },
  { key: "iocs_deleted", label: "Indicators deleted" },
  {
    key: "handoff_credentials_redacted",
    label: "Handoff credentials redacted",
  },
  { key: "operations_redacted", label: "Operations redacted" },
];

const TELEMETRY_STATUS: Record<ErasureResult["telemetry"] & string, string> = {
  not_configured: "",
  pending: "Telemetry (ClickHouse) will be searched and erased too.",
  deleted: "Telemetry (ClickHouse) erased.",
  failed:
    "Telemetry (ClickHouse) erasure failed; the database erasure stands. Erase again to retry.",
};

function toDays(p: RetentionPolicy | undefined): Days {
  return {
    events: String(p?.events_days ?? 0),
    sessions: String(p?.sessions_days ?? 0),
    alerts: String(p?.alerts_days ?? 0),
  };
}

function toPolicy(d: Days): RetentionPolicy {
  return {
    events_days: Number(d.events),
    sessions_days: Number(d.sessions),
    alerts_days: Number(d.alerts),
  };
}

function lines(v: string): string[] {
  return v
    .split("\n")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Mirrors the API rule: deleting a session deletes its events and alerts. */
export function retentionError(d: Days): string | null {
  const values = [d.events, d.sessions, d.alerts].map(Number);
  if (values.some((v) => !Number.isInteger(v) || v < 0 || v > MAX_DAYS)) {
    return `Days must be whole numbers from 0 to ${MAX_DAYS}.`;
  }
  const [events, sessions, alerts] = values;
  if (
    sessions > 0 &&
    (events < 1 || events > sessions || alerts < 1 || alerts > sessions)
  ) {
    return "With session retention set, events and alerts must expire between 1 day and the session retention (deleting a session deletes its events and alerts).";
  }
  return null;
}

function RetentionRow({
  label,
  help,
  days,
  disabled,
  onChange,
  action,
}: {
  label: string;
  help: string;
  days: Days;
  disabled: boolean;
  onChange: (d: Days) => void;
  action?: React.ReactNode;
}) {
  const error = retentionError(days);
  const id = label.toLowerCase().replace(/\s+/g, "-");
  return (
    <li className="space-y-2 px-4 py-3">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-sm font-medium">{label}</p>
          <p className="text-xs text-muted-foreground">{help}</p>
        </div>
        {action}
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        {(["events", "sessions", "alerts"] as const).map((k) => (
          <div key={k} className="space-y-1">
            <Label htmlFor={`${id}-${k}`} className="text-xs capitalize">
              {k} (days)
            </Label>
            <Input
              id={`${id}-${k}`}
              type="number"
              min={0}
              max={MAX_DAYS}
              value={days[k]}
              disabled={disabled}
              onChange={(e) => onChange({ ...days, [k]: e.target.value })}
            />
          </div>
        ))}
      </div>
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
    </li>
  );
}

function Form({
  workspaceId,
  data,
  canEdit,
}: {
  workspaceId: string;
  data: PrivacySettings;
  canEdit: boolean;
}) {
  const update = useUpdatePrivacySettings(workspaceId);
  const [cidrs, setCidrs] = useState((data.internal_cidrs ?? []).join("\n"));
  const [actorsInternal, setActorsInternal] = useState(
    data.known_actors_are_internal ?? true,
  );
  const [days, setDays] = useState<Record<ClassKey, Days>>({
    employee: toDays(data.employee),
    standard: toDays(data.standard),
  });
  const [mode, setMode] = useState<PseudonymizeMode>(
    data.pseudonymize ?? "off",
  );
  const [hold, setHold] = useState(data.legal_hold ?? false);
  const [reason, setReason] = useState(data.legal_hold_reason ?? "");

  const badCidrs = lines(cidrs).filter((c) => !isValidCidr(c));
  const holdError =
    hold && !reason.trim() ? "A legal hold needs a reason." : null;
  const valid =
    badCidrs.length === 0 &&
    !retentionError(days.employee) &&
    !retentionError(days.standard) &&
    !holdError;
  const modeHelp = MODES.find((m) => m.value === mode)?.help;

  function setClass(k: ClassKey, d: Days) {
    setDays((cur) => ({ ...cur, [k]: d }));
  }

  function save() {
    update.mutate(
      {
        internal_cidrs: lines(cidrs),
        known_actors_are_internal: actorsInternal,
        employee: toPolicy(days.employee),
        standard: toPolicy(days.standard),
        pseudonymize: mode,
        legal_hold: hold,
        legal_hold_reason: reason.trim(),
      },
      {
        onSuccess: () => toast.success("Privacy settings saved"),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <div className="space-y-6">
      {canEdit ? null : (
        <p className="text-sm text-muted-foreground">
          Read-only: only workspace admins can change privacy settings.
        </p>
      )}

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Employee telemetry</h4>
        <div className="space-y-1.5">
          <Label htmlFor="internal-cidrs">
            Internal networks (one CIDR per line)
          </Label>
          <Textarea
            id="internal-cidrs"
            rows={4}
            className="font-mono text-xs"
            placeholder="10.20.0.0/16"
            value={cidrs}
            disabled={!canEdit}
            onChange={(e) => setCidrs(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            Offices, VPN pools, CI runners. Sources inside them are employee
            telemetry, can be pseudonymized and are never listed in block feeds.
          </p>
          {badCidrs.length > 0 ? (
            <p role="alert" className="text-xs text-destructive">
              Invalid CIDR: {badCidrs.join(", ")}
            </p>
          ) : null}
        </div>
        <div className="flex items-center gap-3">
          <Switch
            id="actors-internal"
            checked={actorsInternal}
            disabled={!canEdit}
            onCheckedChange={setActorsInternal}
          />
          <Label htmlFor="actors-internal">
            Sessions of known actors are employee telemetry
          </Label>
        </div>
      </section>

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Retention</h4>
        <p className="text-xs text-muted-foreground">
          0 keeps a record type forever. Retention is off until you set days;
          sessions with an open or acknowledged alert are kept until it is
          closed.
        </p>
        <ul className="divide-y rounded-md border">
          <RetentionRow
            label="Employee telemetry"
            help="Internal sources and known-actor sessions. Recommended: 30 / 90 / 90 days."
            days={days.employee}
            disabled={!canEdit}
            onChange={(d) => setClass("employee", d)}
            action={
              canEdit ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setClass("employee", RECOMMENDED)}
                >
                  Use recommended
                </Button>
              ) : null
            }
          />
          <RetentionRow
            label="Standard"
            help="Everything else: attackers, scanners, unknown sources."
            days={days.standard}
            disabled={!canEdit}
            onChange={(d) => setClass("standard", d)}
          />
        </ul>
      </section>

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Pseudonymization</h4>
        <div className="max-w-sm space-y-1.5">
          <Label>Internal addresses and usernames</Label>
          <Select
            value={mode}
            disabled={!canEdit}
            onValueChange={(v) => setMode(v as PseudonymizeMode)}
          >
            <SelectTrigger aria-label="Pseudonymization mode">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {MODES.map((m) => (
                <SelectItem key={m.value} value={m.value}>
                  {m.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <p className="text-xs text-muted-foreground">{modeHelp}</p>
        {mode !== "off" && lines(cidrs).length === 0 ? (
          <p className="text-xs text-destructive">
            Add internal networks: only their sources are pseudonymized.
          </p>
        ) : null}
      </section>

      <section className="space-y-3">
        <h4 className="text-sm font-medium">Legal hold</h4>
        <div className="flex items-center gap-3">
          <Switch
            id="legal-hold"
            checked={hold}
            disabled={!canEdit}
            onCheckedChange={setHold}
          />
          <Label htmlFor="legal-hold">
            Suspend every deletion (retention, partition drops, erasure)
          </Label>
        </div>
        {hold ? (
          <div className="max-w-md space-y-1.5">
            <Label htmlFor="legal-hold-reason">
              Reason (case or ticket reference, no personal data)
            </Label>
            <Input
              id="legal-hold-reason"
              value={reason}
              maxLength={500}
              disabled={!canEdit}
              onChange={(e) => setReason(e.target.value)}
            />
            {holdError ? (
              <p role="alert" className="text-xs text-destructive">
                {holdError}
              </p>
            ) : null}
          </div>
        ) : null}
      </section>

      {canEdit ? (
        <Button size="sm" disabled={!valid || update.isPending} onClick={save}>
          {update.isPending ? "Saving..." : "Save privacy settings"}
        </Button>
      ) : null}
    </div>
  );
}

function EraseDialog({
  workspaceId,
  open,
  onOpenChange,
  legalHold,
}: {
  workspaceId: string;
  open: boolean;
  onOpenChange: (v: boolean) => void;
  legalHold: boolean;
}) {
  const preview = useErasurePreview(workspaceId);
  const erase = useErase(workspaceId);
  const [kind, setKind] = useState<ErasureSubjectKind>("ip");
  const [value, setValue] = useState("");

  function reset() {
    preview.reset();
    erase.reset();
  }

  function close(v: boolean) {
    if (!v) {
      reset();
      setKind("ip");
      setValue("");
    }
    onOpenChange(v);
  }

  function runPreview() {
    erase.reset();
    preview.mutate(
      { kind, value: value.trim() },
      { onError: (e) => toast.error(apiErrorMessage(e)) },
    );
  }

  function confirm() {
    erase.mutate(
      { kind, value: value.trim() },
      {
        onSuccess: () => toast.success("Data erased"),
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  const shown = erase.data ?? preview.data;
  const nothing = shown ? RESULT_ROWS.every((r) => shown[r.key] === 0) : false;

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent size="sm">
        <DialogHeader>
          <DialogTitle>Erase data about a person</DialogTitle>
          <DialogDescription>
            Finds everything about one internal address or username in this
            workspace, including its pseudonym. Preview first; erasing is
            irreversible and audited without storing the identifier.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {legalHold ? (
            <Alert>
              <ScaleIcon />
              <AlertTitle>Legal hold</AlertTitle>
              <AlertDescription>
                Erasure is suspended while the workspace is under a legal hold.
                The preview still works.
              </AlertDescription>
            </Alert>
          ) : null}
          <div className="space-y-1.5">
            <Label>Identifier</Label>
            <Select
              value={kind}
              onValueChange={(v) => {
                setKind(v as ErasureSubjectKind);
                reset();
              }}
            >
              <SelectTrigger aria-label="Identifier kind">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ip">IP address</SelectItem>
                <SelectItem value="username">Username</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="erase-value">Value</Label>
            <Input
              id="erase-value"
              className="font-mono"
              placeholder={kind === "ip" ? "10.20.4.17" : "jdoe"}
              value={value}
              onChange={(e) => {
                setValue(e.target.value);
                reset();
              }}
            />
          </div>
          {shown ? (
            <div className="space-y-2">
              <p className="text-xs text-muted-foreground">
                {erase.data ? "Erased" : "Would erase"} · subject{" "}
                <span className="font-mono">{shown.subject}</span>
              </p>
              {nothing ? (
                <p className="text-sm">Nothing stored for this identifier.</p>
              ) : (
                <ul className="divide-y rounded-md border text-sm">
                  {RESULT_ROWS.filter((r) => shown[r.key] !== 0).map((r) => (
                    <li
                      key={r.key}
                      className="flex justify-between px-3 py-1.5"
                    >
                      <span>{r.label}</span>
                      <span className="font-mono">{String(shown[r.key])}</span>
                    </li>
                  ))}
                </ul>
              )}
              {shown.telemetry && TELEMETRY_STATUS[shown.telemetry] ? (
                <p
                  className={
                    shown.telemetry === "failed"
                      ? "text-xs text-destructive"
                      : "text-xs text-muted-foreground"
                  }
                >
                  {TELEMETRY_STATUS[shown.telemetry]}
                </p>
              ) : null}
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          {erase.data ? (
            <Button size="sm" onClick={() => close(false)}>
              Done
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant="outline"
                disabled={!value.trim() || preview.isPending}
                onClick={runPreview}
              >
                {preview.isPending ? "Searching..." : "Preview"}
              </Button>
              <Button
                size="sm"
                variant="destructive"
                disabled={
                  !preview.data || nothing || legalHold || erase.isPending
                }
                onClick={confirm}
              >
                {erase.isPending ? "Erasing..." : "Erase"}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function PrivacyTab({
  workspaceId,
  canEdit,
}: {
  workspaceId: string;
  canEdit: boolean;
}) {
  const q = usePrivacySettings(workspaceId);
  const [eraseOpen, setEraseOpen] = useState(false);
  return (
    <div className="space-y-6">
      <Alert>
        <ScaleIcon />
        <AlertTitle>LGPD / GDPR</AlertTitle>
        <AlertDescription>
          Retention, pseudonymization and erasure for telemetry about your own
          people. Not legal advice: see the privacy documentation and the pilot
          guide for the legal basis, a DPIA checklist and an employee notice
          template.
        </AlertDescription>
      </Alert>
      {q.isError ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : q.isLoading || !q.data ? (
        <TableSkeleton rows={4} />
      ) : (
        <>
          <Form
            key={q.dataUpdatedAt}
            workspaceId={workspaceId}
            data={q.data}
            canEdit={canEdit}
          />
          {canEdit ? (
            <section className="space-y-3 border-t pt-6">
              <h4 className="text-sm font-medium">Data subject requests</h4>
              <p className="text-xs text-muted-foreground">
                Erase the events, sessions, alerts and indicators of one
                internal address or username.
              </p>
              <Button
                size="sm"
                variant="outline"
                onClick={() => setEraseOpen(true)}
              >
                <EraserIcon /> Erase data...
              </Button>
              <EraseDialog
                workspaceId={workspaceId}
                open={eraseOpen}
                onOpenChange={setEraseOpen}
                legalHold={q.data.legal_hold ?? false}
              />
            </section>
          ) : null}
        </>
      )}
    </div>
  );
}
