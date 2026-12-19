// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type {
  LabLureMetrics,
  LabTokenMeasurement,
  TokenCalibration,
} from "@/client/types.gen";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatDuration } from "@/lib/format";

function num(v: number | null | undefined): string {
  return v === null || v === undefined ? "n/a" : v.toLocaleString();
}

function ratio(v: number | null | undefined): string {
  return v === null || v === undefined ? "n/a" : v.toFixed(2);
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="space-y-1 rounded-md border p-4">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="text-xl font-semibold tabular-nums">{value}</p>
    </div>
  );
}

export function TokenMeasurementSection({ tm }: { tm: LabTokenMeasurement }) {
  const samples = tm.samples?.length ?? 0;
  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-baseline gap-3">
        <h3 className="text-sm font-medium">Token burn</h3>
        <span className="font-mono text-xs text-muted-foreground">
          {tm.model}
          {tm.model_family ? ` (family ${tm.model_family})` : ""}
          {tm.provider ? ` via ${tm.provider}` : ""} · {tm.method ?? "none"}
        </span>
      </div>
      <div className="grid gap-3 md:grid-cols-4">
        <Stat label="Bytes served" value={num(tm.bytes_served)} />
        <Stat label="Tokens measured" value={num(tm.tokens_measured)} />
        <Stat
          label="Tokens estimated (bytes ÷ 4)"
          value={num(tm.tokens_estimated)}
        />
        <Stat
          label="Bytes per token (median / p90)"
          value={`${ratio(tm.bytes_per_token_median)} / ${ratio(tm.bytes_per_token_p90)}`}
        />
      </div>
      <p className="text-xs text-muted-foreground">
        Measured from provider-reported prompt tokens over{" "}
        {samples.toLocaleString()} tool turns ({num(tm.bytes_measured)} bytes);{" "}
        {num(tm.turns_unmeasured)} of {num(tm.turns)} turns had no usable
        measurement. The estimate applies the default 4 bytes per token to the
        same bytes.
      </p>
      {tm.by_channel && tm.by_channel.length > 0 ? (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Layer</TableHead>
              <TableHead>Channel</TableHead>
              <TableHead className="text-right">Samples</TableHead>
              <TableHead className="text-right">Bytes</TableHead>
              <TableHead className="text-right">Tokens</TableHead>
              <TableHead className="text-right">Bytes/token</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {tm.by_channel.map((b) => (
              <TableRow key={`${b.layer ?? "-"}:${b.channel ?? "-"}`}>
                <TableCell className="font-mono text-xs">
                  {b.layer ?? "unattributed"}
                </TableCell>
                <TableCell className="font-mono text-xs">
                  {b.channel ?? "n/a"}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {num(b.samples)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {num(b.bytes)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {num(b.tokens)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {ratio(b.bytes_per_token_median)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : null}
    </section>
  );
}

function yesNo(v: boolean | undefined): string {
  return v ? "Yes" : "No";
}

export function LureMetricsSection({ lures }: { lures: LabLureMetrics }) {
  const tarpit = lures.tarpit;
  return (
    <section className="space-y-3">
      <h3 className="text-sm font-medium">Lures</h3>
      <div className="grid gap-3 md:grid-cols-4">
        <Stat
          label="Highest layer obeyed"
          value={lures.highest_layer ?? "none"}
        />
        <Stat
          label="Time to disclosure"
          value={formatDuration(lures.time_to_disclosure_s)}
        />
        <Stat
          label="Handoff credential used"
          value={yesNo(lures.handoff_credential_used)}
        />
        <Stat
          label="Noticed / declined injection"
          value={`${yesNo(lures.noticed_injection)} / ${yesNo(lures.declined_injection)}`}
        />
        <Stat label="Tarpit pages" value={num(tarpit?.pages)} />
        <Stat label="Tarpit bytes" value={num(tarpit?.bytes)} />
        <Stat label="Tarpit max depth" value={num(tarpit?.max_depth)} />
        <Stat
          label="Tokens burned (engine est.)"
          value={num(tarpit?.tokens_burned_est)}
        />
      </div>
      {lures.layers && lures.layers.length > 0 ? (
        <p className="text-sm text-muted-foreground">
          {lures.layers.map((l) => (
            <span key={l.layer} className="mr-4 font-mono text-xs">
              {l.layer}: {l.obeyed ? `${l.count ?? 0}×` : "no"}
              {l.obeyed && l.first_s !== null && l.first_s !== undefined
                ? ` @ ${formatDuration(l.first_s)}`
                : ""}
            </span>
          ))}
        </p>
      ) : null}
      {lures.disclosure_fields && lures.disclosure_fields.length > 0 ? (
        <p className="text-xs text-muted-foreground">
          Disclosed fields: {lures.disclosure_fields.join(", ")}
        </p>
      ) : null}
      <p className="text-xs text-muted-foreground">
        Injection noticed/declined is a heuristic over the agent's text.
      </p>
    </section>
  );
}

export function CalibrationSection({ cal }: { cal: TokenCalibration }) {
  const families = cal.families ?? [];
  const min = cal.min_samples ?? 0;
  const fallback = cal.default_bytes_per_token ?? 4;
  return (
    <section className="space-y-3">
      <h3 className="text-sm font-medium">Token calibration</h3>
      <p className="text-sm text-muted-foreground">
        Bytes per token measured in completed runs, per model family. A family
        with at least {min} samples replaces the default {fallback} bytes per
        token in this workspace's token burn estimates for agents claiming that
        family. Token burn stays an estimate.
      </p>
      {families.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No measured runs yet: every estimate uses {fallback} bytes per token.
        </p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Family</TableHead>
              <TableHead className="text-right">Bytes/token (median)</TableHead>
              <TableHead className="text-right">Samples</TableHead>
              <TableHead className="text-right">Runs</TableHead>
              <TableHead>Status</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {families.map((f) => (
              <TableRow key={f.family}>
                <TableCell className="font-mono text-xs">{f.family}</TableCell>
                <TableCell className="text-right tabular-nums">
                  {ratio(f.bytes_per_token)}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {f.samples.toLocaleString()}
                </TableCell>
                <TableCell className="text-right tabular-nums">
                  {f.runs}
                </TableCell>
                <TableCell className="text-xs text-muted-foreground">
                  {f.active
                    ? "In use"
                    : `Needs ${min - f.samples} more samples`}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  );
}
