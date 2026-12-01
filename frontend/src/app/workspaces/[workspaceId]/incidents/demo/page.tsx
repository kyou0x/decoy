"use client";

import { useMemo } from "react";
import { InvestigationView } from "@/components/investigation/investigation-view";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { DEMO_INCIDENT } from "@/lib/mock";

export default function DemoIncidentPage() {
  const workspaceId = useWorkspaceId();
  const data = useMemo(
    () => ({
      ...DEMO_INCIDENT,
      backHref: `/workspaces/${workspaceId}/threat-map`,
    }),
    [workspaceId],
  );
  return <InvestigationView data={data} />;
}
