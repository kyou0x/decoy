// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useState } from "react";
import { toast } from "sonner";
import type {
  RuleDefinitionInput,
  RuleRead,
  RuleScope,
  Severity,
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
import { useCreateRule, useUpdateRule } from "@/hooks/use-rules";
import { apiErrorMessage } from "@/lib/api";

const SEVERITIES: Severity[] = ["low", "medium", "high", "critical"];

const TEMPLATE: RuleDefinitionInput = {
  when: {
    all: [
      { field: "action", op: "eq", value: "http.request" },
      { field: "http.path", op: "regex", value: "^/admin" },
    ],
  },
  threshold: 3,
  window: "10m",
};

/**
 * Create a custom rule (`rule` null) or edit one. Definitions use the rules DSL:
 * ops eq, neq, in, contains, gte, lte, exists, regex, cidr; combinators all, any, not.
 */
export function RuleEditorDialog({
  workspaceId,
  open,
  rule,
  onOpenChange,
}: {
  workspaceId: string;
  open: boolean;
  rule: RuleRead | null;
  onOpenChange: (open: boolean) => void;
}) {
  const [key, setKey] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<Severity>("medium");
  const [scope, setScope] = useState<RuleScope>("event");
  const [techniques, setTechniques] = useState("");
  const [definition, setDefinition] = useState("");
  const create = useCreateRule(workspaceId);
  const update = useUpdateRule(workspaceId);
  const pending = create.isPending || update.isPending;

  useEffect(() => {
    if (!open) return;
    setKey(rule?.key ?? "ws.");
    setName(rule?.name ?? "");
    setDescription(rule?.description ?? "");
    setSeverity(rule?.severity ?? "medium");
    setScope(rule?.scope ?? "event");
    setTechniques(rule?.techniques.join(", ") ?? "");
    setDefinition(JSON.stringify(rule?.definition ?? TEMPLATE, null, 2));
  }, [open, rule]);

  function save() {
    let parsed: RuleDefinitionInput;
    try {
      parsed = JSON.parse(definition) as RuleDefinitionInput;
    } catch {
      toast.error("The definition is not valid JSON.");
      return;
    }
    const techs = techniques
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
    const done = {
      onSuccess: () => {
        toast.success(rule ? "Rule updated" : "Rule created");
        onOpenChange(false);
      },
      onError: (e: unknown) => toast.error(apiErrorMessage(e)),
    };
    if (rule) {
      update.mutate(
        {
          ruleId: rule.id,
          body: {
            name,
            description,
            severity,
            techniques: techs,
            definition: parsed,
          },
        },
        done,
      );
    } else {
      create.mutate(
        {
          key,
          name,
          description,
          severity,
          scope,
          techniques: techs,
          definition: parsed,
        },
        done,
      );
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent size="xl">
        <DialogHeader>
          <DialogTitle>{rule ? "Edit rule" : "New rule"}</DialogTitle>
          <DialogDescription>
            Custom rules use the same DSL as the built-ins. Conditions are
            validated (size, regex, CIDR) before they are saved.
          </DialogDescription>
        </DialogHeader>
        <DialogBody>
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="rule-key">Key</Label>
              <Input
                id="rule-key"
                className="font-mono"
                value={key}
                disabled={rule !== null}
                onChange={(e) => setKey(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="rule-name">Name</Label>
              <Input
                id="rule-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Severity</Label>
              <Select
                value={severity}
                onValueChange={(v) => setSeverity(v as Severity)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {SEVERITIES.map((s) => (
                    <SelectItem key={s} value={s}>
                      {s}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-1.5">
              <Label>Scope</Label>
              <Select
                value={scope}
                disabled={rule !== null}
                onValueChange={(v) => setScope(v as RuleScope)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="event">
                    event (per event, threshold in a window)
                  </SelectItem>
                  <SelectItem value="session">
                    session (features.*, scores.*, classification)
                  </SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="rule-description">Description</Label>
            <Input
              id="rule-description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="rule-techniques">
              MITRE techniques (comma-separated)
            </Label>
            <Input
              id="rule-techniques"
              className="font-mono"
              placeholder="T1595, T1190"
              value={techniques}
              onChange={(e) => setTechniques(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="rule-definition">Definition (JSON)</Label>
            <Textarea
              id="rule-definition"
              className="font-mono text-xs"
              rows={12}
              value={definition}
              onChange={(e) => setDefinition(e.target.value)}
            />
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
          <Button size="sm" onClick={save} disabled={pending}>
            {pending ? "Saving..." : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
