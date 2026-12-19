// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { Checkbox } from "@/components/ui/checkbox";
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

type Prop = {
  type?: string;
  title?: string;
  description?: string;
  enum?: string[];
  default?: unknown;
  minimum?: number;
  maximum?: number;
  maxLength?: number;
  items?: Prop;
  $ref?: string;
  anyOf?: Prop[];
};

type Schema = {
  properties?: Record<string, Prop>;
  required?: string[];
  $defs?: Record<string, Prop>;
};

// Resolve `$ref` into `$defs` and collapse `anyOf: [X, null]` (Optional[X])
// so the renderer only sees plain types. Own keys (default, title) win.
function resolve(p: Prop, defs: Record<string, Prop>, depth = 0): Prop {
  if (depth > 4) return p;
  let out: Prop = p;
  if (p.$ref) {
    const target = defs[p.$ref.replace("#/$defs/", "")];
    const { $ref: _ref, ...own } = p;
    out = { ...(target ? resolve(target, defs, depth + 1) : {}), ...own };
  }
  if (out.anyOf) {
    const first = out.anyOf.find((a) => a.type !== "null");
    const { anyOf: _any, ...own } = out;
    out = { ...(first ? resolve(first, defs, depth + 1) : {}), ...own };
  }
  if (out.items) out = { ...out, items: resolve(out.items, defs, depth + 1) };
  return out;
}

export type ConfigValue = Record<string, unknown>;

function asProp(v: unknown): Prop {
  return typeof v === "object" && v !== null ? (v as Prop) : {};
}

// Small schema-to-field renderer: string, number, boolean, enum, string array.
export function SchemaForm({
  schema,
  value,
  onChange,
}: {
  schema: Record<string, unknown>;
  value: ConfigValue;
  onChange: (next: ConfigValue) => void;
}) {
  const s = schema as Schema;
  const entries = Object.entries(s.properties ?? {});
  if (entries.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">This type has no options.</p>
    );
  }
  const set = (k: string, v: unknown) => onChange({ ...value, [k]: v });

  return (
    <div className="space-y-4">
      {entries.map(([key, raw]) => {
        const p = resolve(asProp(raw), s.$defs ?? {});
        const label = p.title ?? key;
        const required = s.required?.includes(key);
        const current = value[key];
        const id = `cfg-${key}`;

        if (p.type === "boolean") {
          return (
            <div key={key} className="flex items-center gap-2">
              <Checkbox
                id={id}
                checked={Boolean(current)}
                onCheckedChange={(c) => set(key, c === true)}
              />
              <Label htmlFor={id}>{label}</Label>
            </div>
          );
        }
        if (p.enum) {
          return (
            <div key={key} className="space-y-1.5">
              <Label>{label}</Label>
              <Select
                value={String(current ?? p.enum[0])}
                onValueChange={(v) => set(key, v)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {p.enum.map((o) => (
                    <SelectItem key={o} value={o}>
                      {o}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          );
        }
        if (p.type === "array" && p.items?.enum) {
          const options = p.items.enum;
          const selected = Array.isArray(current) ? current.map(String) : [];
          return (
            <div key={key} className="space-y-1.5">
              <Label>{label}</Label>
              <div className="grid gap-2 sm:grid-cols-2">
                {options.map((o) => (
                  <div key={o} className="flex items-center gap-2">
                    <Checkbox
                      id={`${id}-${o}`}
                      checked={selected.includes(o)}
                      onCheckedChange={(c) =>
                        set(
                          key,
                          c === true
                            ? [...selected, o]
                            : selected.filter((x) => x !== o),
                        )
                      }
                    />
                    <Label htmlFor={`${id}-${o}`} className="font-mono text-xs">
                      {o}
                    </Label>
                  </div>
                ))}
              </div>
            </div>
          );
        }
        if (p.type === "array") {
          const lines = Array.isArray(current)
            ? current.map(String).join("\n")
            : "";
          return (
            <div key={key} className="space-y-1.5">
              <Label htmlFor={id}>{label} (one per line)</Label>
              <Textarea
                id={id}
                rows={3}
                value={lines}
                onChange={(e) =>
                  set(
                    key,
                    e.target.value
                      .split("\n")
                      .map((l) => l.trim())
                      .filter(Boolean),
                  )
                }
              />
            </div>
          );
        }
        if (p.type === "number" || p.type === "integer") {
          return (
            <div key={key} className="space-y-1.5">
              <Label htmlFor={id}>{label}</Label>
              <Input
                id={id}
                type="number"
                min={p.minimum}
                max={p.maximum}
                value={current === undefined ? "" : String(current)}
                onChange={(e) =>
                  set(
                    key,
                    e.target.value === "" ? undefined : Number(e.target.value),
                  )
                }
              />
            </div>
          );
        }
        return (
          <div key={key} className="space-y-1.5">
            <Label htmlFor={id}>
              {label}
              {required ? " *" : ""}
            </Label>
            <Input
              id={id}
              maxLength={p.maxLength}
              value={typeof current === "string" ? current : ""}
              onChange={(e) =>
                set(
                  key,
                  e.target.value === "" && !required
                    ? undefined
                    : e.target.value,
                )
              }
            />
            {p.description ? (
              <p className="text-xs text-muted-foreground">{p.description}</p>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}
