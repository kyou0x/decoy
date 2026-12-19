// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { NetworkIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { GraphCanvas, GraphLegend } from "@/components/graph/graph-canvas";
import { Skeleton } from "@/components/ui/skeleton";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { useWorkspaceGraph } from "@/hooks/use-graph";
import { useWorkspaceId } from "@/hooks/use-workspace-id";

const RANGES: Record<string, number | null> = {
  "1h": 3600,
  "24h": 86400,
  "7d": 604800,
  all: null,
};

export default function GraphPage() {
  const workspaceId = useWorkspaceId();
  const [range, setRange] = useState("24h");
  const since = useMemo(() => {
    const s = RANGES[range];
    return s === null ? null : new Date(Date.now() - s * 1000).toISOString();
  }, [range]);
  const graphQuery = useWorkspaceGraph(workspaceId, since);
  const { data, isLoading } = graphQuery;

  return (
    <PageBody wide>
      <PageHeader
        title="Attack graph"
        description="Actors, source IPs, decoys, credentials and techniques across the workspace."
        actions={
          <ToggleGroup
            type="single"
            variant="outline"
            size="sm"
            value={range}
            onValueChange={(v) => v && setRange(v)}
          >
            {Object.keys(RANGES).map((r) => (
              <ToggleGroupItem key={r} value={r}>
                {r}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
        }
      />
      {graphQuery.isError ? (
        <ErrorState
          error={graphQuery.error}
          onRetry={() => graphQuery.refetch()}
        />
      ) : isLoading ? (
        <Skeleton className="h-[36rem] w-full" />
      ) : !data || data.nodes.length === 0 ? (
        <EmptyState
          icon={NetworkIcon}
          title="No graph data in this range"
          description="The graph builds as sessions touch your decoys. Try a wider time range."
        />
      ) : (
        <>
          <GraphLegend />
          <GraphCanvas graph={data} height="calc(100vh - 16rem)" />
        </>
      )}
    </PageBody>
  );
}
