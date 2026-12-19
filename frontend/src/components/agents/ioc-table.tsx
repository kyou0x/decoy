// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type { IocRead, IocState } from "@/client/types.gen";
import { RelativeTime } from "@/components/common/relative-time";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { absolute } from "@/lib/format";

const STATE_VARIANT: Record<IocState, "default" | "secondary" | "outline"> = {
  active: "default",
  expired: "secondary",
  revoked: "outline",
};

const VERDICT_CLASS: Record<string, string> = {
  malicious: "bg-sev-critical/15 text-sev-critical",
  suspicious: "bg-sev-medium/15 text-sev-medium",
  benign: "bg-muted text-muted-foreground",
  unknown: "bg-muted text-muted-foreground",
};

function stateTitle(i: IocRead): string {
  if (i.state === "revoked") return `Revoked: ${i.revoked_reason ?? ""}`;
  return `${i.state === "active" ? "Valid until" : "Expired"} ${absolute(i.valid_until)}`;
}

const UNTRUSTED_TYPES = new Set([
  "model_claim",
  "operator_claim",
  "objective",
  "tool_name",
  "prompt_fragment",
]);

export function IocTable({
  data,
  empty,
  footer,
  onRevoke,
  onRestore,
}: {
  data: IocRead[];
  empty?: React.ReactNode;
  footer?: React.ReactNode;
  /** Shows revoke/restore actions when set. */
  onRevoke?: (ioc: IocRead) => void;
  onRestore?: (ioc: IocRead) => void;
}) {
  return (
    <DataTable
      data={data}
      empty={empty}
      footer={footer}
      sortAccessors={{
        type: (i) => i.type,
        sightings: (i) => i.sighting_count,
        confidence: (i) => i.confidence,
        seen: (i) => i.last_seen_at,
      }}
      columns={[
        {
          header: "Type",
          id: "type",
          cell: ({ row }) => (
            <Badge variant="outline" className="font-mono text-[10px]">
              {row.original.type}
            </Badge>
          ),
        },
        {
          header: "Value",
          id: "value",
          cell: ({ row }) => (
            <span
              className="block max-w-[28rem] truncate font-mono text-xs"
              title={
                UNTRUSTED_TYPES.has(row.original.type)
                  ? `self-reported, untrusted: ${row.original.value}`
                  : row.original.value
              }
            >
              {row.original.value}
            </span>
          ),
        },
        {
          header: "Sightings",
          id: "sightings",
          cell: ({ row }) => (
            <span className="font-mono text-xs">
              {row.original.sighting_count}
            </span>
          ),
        },
        {
          header: "Confidence",
          id: "confidence",
          cell: ({ row }) => (
            <span className="font-mono text-xs">{row.original.confidence}</span>
          ),
        },
        {
          header: "Last seen",
          id: "seen",
          cell: ({ row }) => <RelativeTime value={row.original.last_seen_at} />,
        },
        {
          header: "Enrichment",
          id: "enrichment",
          cell: ({ row }) => (
            <div className="flex max-w-[16rem] flex-wrap gap-1">
              {row.original.enrichments?.map((e) => (
                <span
                  key={e.connector_id}
                  className={`rounded-sm px-1.5 py-px text-[11px] ${VERDICT_CLASS[e.verdict] ?? "bg-muted"}`}
                  title={e.summary}
                >
                  {e.connector_name}:{" "}
                  {e.verdict === "unknown" && e.summary
                    ? e.summary.slice(0, 40)
                    : e.verdict}
                </span>
              ))}
            </div>
          ),
        },
        {
          header: "State",
          id: "state",
          cell: ({ row }) => (
            <Badge
              variant={STATE_VARIANT[row.original.state]}
              title={stateTitle(row.original)}
            >
              {row.original.state}
            </Badge>
          ),
        },
        ...(onRevoke && onRestore
          ? [
              {
                header: "",
                id: "actions",
                cell: ({ row }: { row: { original: IocRead } }) =>
                  row.original.state === "revoked" ? (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => onRestore(row.original)}
                    >
                      Restore
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => onRevoke(row.original)}
                    >
                      Revoke
                    </Button>
                  ),
              },
            ]
          : []),
      ]}
    />
  );
}
