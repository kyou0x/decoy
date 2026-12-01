"use client";

import { ListChecksIcon } from "lucide-react";
import { toast } from "sonner";
import { SeverityBadge } from "@/components/alerts/severity-badge";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { useRules, useToggleRule } from "@/hooks/use-rules";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

export default function RulesPage() {
  const workspaceId = useWorkspaceId();
  const rules = useRules(workspaceId);
  const { data, isLoading } = rules;
  const toggle = useToggleRule(workspaceId);

  return (
    <PageBody wide>
      <PageHeader
        title="Rules"
        description="Detection rules that turn events and sessions into alerts."
      />
      {rules.isError ? (
        <ErrorState error={rules.error} onRetry={() => rules.refetch()} />
      ) : isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={data ?? []}
          empty={
            <EmptyState
              icon={ListChecksIcon}
              title="No rules"
              description="Built-in rules appear here once the engine has loaded them."
            />
          }
          columns={[
            {
              header: "Rule",
              id: "rule",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <p className="font-medium">{row.original.name}</p>
                  <p className="text-xs text-muted-foreground">
                    {row.original.description}
                  </p>
                </div>
              ),
            },
            {
              header: "Severity",
              id: "sev",
              cell: ({ row }) => (
                <SeverityBadge value={row.original.severity} />
              ),
            },
            {
              header: "Scope",
              id: "scope",
              cell: ({ row }) => (
                <Badge variant="outline">{row.original.scope}</Badge>
              ),
            },
            {
              header: "Techniques",
              id: "tech",
              cell: ({ row }) => (
                <span className="font-mono text-xs text-muted-foreground">
                  {row.original.techniques.join(", ")}
                </span>
              ),
            },
            {
              header: "Enabled",
              id: "enabled",
              cell: ({ row }) => (
                <Switch
                  checked={row.original.enabled}
                  onCheckedChange={(enabled) =>
                    toggle.mutate(
                      { ruleId: row.original.id, enabled },
                      { onError: (e) => toast.error(apiErrorMessage(e)) },
                    )
                  }
                />
              ),
            },
          ]}
        />
      )}
    </PageBody>
  );
}
