// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { PlusIcon, Trash2Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import type {
  RuleConditionInput,
  RuleExceptionInput,
  RuleRead,
} from "@/client/types.gen";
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
import { Textarea } from "@/components/ui/textarea";
import { useUpdateRule } from "@/hooks/use-rules";
import { apiErrorMessage } from "@/lib/api";

type Kind = "cidr" | "user_agent" | "json";

type Draft = {
  /** Client-only React key. */
  id: string;
  kind: Kind;
  value: string;
  comment: string;
  /** `YYYY-MM-DD` or empty (never expires). */
  expires: string;
};

const KIND_LABELS: Record<Kind, string> = {
  cidr: "Source IP ranges (CIDR)",
  user_agent: "User agent matches (regex)",
  json: "Advanced condition (JSON)",
};

const PLACEHOLDERS: Record<Kind, string> = {
  cidr: "203.0.113.0/24, 2001:db8::/32",
  user_agent: "^internal-scanner/",
  json: '{"field": "decoy.name", "op": "eq", "value": "staging-api"}',
};

function toDraft(e: RuleExceptionInput): Draft {
  const w = e.when as {
    field?: string;
    op?: string;
    value?: unknown;
  };
  const base = {
    id: crypto.randomUUID(),
    comment: e.comment ?? "",
    expires: e.expires_at ? e.expires_at.slice(0, 10) : "",
  };
  if (w.field === "src_ip" && w.op === "cidr") {
    const v = Array.isArray(w.value) ? w.value : [w.value];
    return { ...base, kind: "cidr", value: v.join(", ") };
  }
  if (w.field === "user_agent" && w.op === "regex") {
    return { ...base, kind: "user_agent", value: String(w.value ?? "") };
  }
  return { ...base, kind: "json", value: JSON.stringify(e.when, null, 2) };
}

function toException(d: Draft): RuleExceptionInput {
  let when: RuleConditionInput;
  if (d.kind === "cidr") {
    const ranges = d.value
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    when = { field: "src_ip", op: "cidr", value: ranges };
  } else if (d.kind === "user_agent") {
    when = { field: "user_agent", op: "regex", value: d.value };
  } else {
    when = JSON.parse(d.value) as RuleConditionInput;
  }
  return {
    when,
    comment: d.comment,
    // End of the chosen day, UTC.
    expires_at: d.expires ? `${d.expires}T23:59:59Z` : null,
  };
}

export function ExceptionsDialog({
  workspaceId,
  rule,
  onOpenChange,
}: {
  workspaceId: string;
  rule: RuleRead | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const update = useUpdateRule(workspaceId);

  useEffect(() => {
    setDrafts(rule ? rule.exceptions.map(toDraft) : []);
  }, [rule]);

  function patch(i: number, next: Partial<Draft>) {
    setDrafts((ds) => ds.map((d, j) => (j === i ? { ...d, ...next } : d)));
  }

  function save() {
    if (!rule) return;
    let exceptions: RuleExceptionInput[];
    try {
      exceptions = drafts.map(toException);
    } catch {
      toast.error("An advanced condition is not valid JSON.");
      return;
    }
    update.mutate(
      { ruleId: rule.id, body: { exceptions } },
      {
        onSuccess: () => {
          toast.success("Exceptions saved");
          onOpenChange(false);
        },
        onError: (e) => toast.error(apiErrorMessage(e)),
      },
    );
  }

  return (
    <Dialog open={rule !== null} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>Exceptions: {rule?.name}</DialogTitle>
          <DialogDescription>
            Events matching an exception do not count toward this rule (a
            session-scope rule is skipped only when every event matches).
            Presenting a decoy or handed-off credential is never excepted.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          {drafts.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No exceptions. The rule applies to every event.
            </p>
          ) : null}
          {drafts.map((d, i) => (
            <div key={d.id} className="space-y-3 rounded-md border p-3">
              <div className="flex items-end gap-2">
                <div className="flex-1 space-y-1.5">
                  <Label>Match</Label>
                  <Select
                    value={d.kind}
                    onValueChange={(v) => patch(i, { kind: v as Kind })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {(Object.keys(KIND_LABELS) as Kind[]).map((k) => (
                        <SelectItem key={k} value={k}>
                          {KIND_LABELS[k]}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor={`exp-${i}`}>Expires (optional)</Label>
                  <Input
                    id={`exp-${i}`}
                    type="date"
                    value={d.expires}
                    onChange={(e) => patch(i, { expires: e.target.value })}
                  />
                </div>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="Remove exception"
                  onClick={() =>
                    setDrafts((ds) => ds.filter((_, j) => j !== i))
                  }
                >
                  <Trash2Icon />
                </Button>
              </div>
              {d.kind === "json" ? (
                <Textarea
                  className="font-mono text-xs"
                  rows={4}
                  value={d.value}
                  placeholder={PLACEHOLDERS.json}
                  onChange={(e) => patch(i, { value: e.target.value })}
                />
              ) : (
                <Input
                  className="font-mono text-xs"
                  value={d.value}
                  placeholder={PLACEHOLDERS[d.kind]}
                  onChange={(e) => patch(i, { value: e.target.value })}
                />
              )}
              <Input
                value={d.comment}
                maxLength={500}
                placeholder="Why (e.g. authorized weekly scan, ticket SEC-123)"
                onChange={(e) => patch(i, { comment: e.target.value })}
              />
            </div>
          ))}
          <Button
            variant="outline"
            size="sm"
            onClick={() =>
              setDrafts((ds) => [
                ...ds,
                {
                  id: crypto.randomUUID(),
                  kind: "cidr",
                  value: "",
                  comment: "",
                  expires: "",
                },
              ])
            }
          >
            <PlusIcon /> Add exception
          </Button>
        </DialogBody>
        <DialogFooter>
          <Button
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button size="sm" onClick={save} disabled={update.isPending}>
            {update.isPending ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
