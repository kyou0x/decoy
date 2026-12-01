import type { IocRead } from "@/client/types.gen";
import { RelativeTime } from "@/components/common/relative-time";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";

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
}: {
  data: IocRead[];
  empty?: React.ReactNode;
  footer?: React.ReactNode;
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
      ]}
    />
  );
}
