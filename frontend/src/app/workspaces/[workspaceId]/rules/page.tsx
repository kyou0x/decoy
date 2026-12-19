// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ListChecksIcon, MoreHorizontalIcon, PlusIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "sonner";
import type { RuleRead } from "@/client/types.gen";
import { SeverityBadge } from "@/components/alerts/severity-badge";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import { ExceptionsDialog } from "@/components/rules/exceptions-dialog";
import { RuleEditorDialog } from "@/components/rules/rule-editor-dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Switch } from "@/components/ui/switch";
import { useAlertStats } from "@/hooks/use-alerts";
import { useDeleteRule, useRules, useUpdateRule } from "@/hooks/use-rules";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

export default function RulesPage() {
  const workspaceId = useWorkspaceId();
  const rules = useRules(workspaceId);
  const { data, isLoading } = rules;
  const toggle = useUpdateRule(workspaceId);
  const alertStats = useAlertStats(workspaceId);
  const stats = useMemo(
    () => new Map((alertStats.data?.rules ?? []).map((r) => [r.rule_key, r])),
    [alertStats.data],
  );
  const remove = useDeleteRule(workspaceId);
  const [editing, setEditing] = useState<RuleRead | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [excepting, setExcepting] = useState<RuleRead | null>(null);
  const [removing, setRemoving] = useState<RuleRead | null>(null);

  function openEditor(rule: RuleRead | null) {
    setEditing(rule);
    setEditorOpen(true);
  }

  function confirmRemove(rule: RuleRead) {
    remove.mutate(rule.id, {
      onSuccess: () =>
        toast.success(rule.origin === "custom" ? "Rule deleted" : "Rule reset"),
      onError: (e) => toast.error(apiErrorMessage(e)),
    });
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Rules"
        description="Detection rules that turn events and sessions into alerts."
        actions={
          <Button size="sm" onClick={() => openEditor(null)}>
            <PlusIcon /> New rule
          </Button>
        }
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
                  <p className="flex items-center gap-2 font-medium">
                    {row.original.name}
                    {row.original.origin !== "builtin" ? (
                      <Badge variant="secondary">{row.original.origin}</Badge>
                    ) : null}
                  </p>
                  <p
                    className="line-clamp-1 max-w-xl text-xs text-muted-foreground"
                    title={row.original.description}
                  >
                    {row.original.description}
                  </p>
                </div>
              ),
            },
            {
              header: "Exceptions",
              id: "exceptions",
              cell: ({ row }) => (
                <Button
                  variant="link"
                  size="sm"
                  className="px-0"
                  onClick={() => setExcepting(row.original)}
                >
                  {row.original.exceptions.length || "none"}
                </Button>
              ),
            },
            {
              header: "False positives (30d)",
              id: "fp",
              cell: ({ row }) => {
                const s = stats.get(row.original.key);
                if (!s)
                  return (
                    <span className="text-xs text-muted-foreground">
                      no alerts
                    </span>
                  );
                const triaged = s.resolved + s.false_positive;
                return (
                  <span
                    className="text-xs"
                    title={`${s.total} alerts: ${s.false_positive} false positive, ${s.resolved} resolved, ${s.suppressed} suppressed`}
                  >
                    {s.false_positive_rate === null
                      ? `${s.total} untriaged`
                      : `${Math.round(s.false_positive_rate * 100)}% of ${triaged}`}
                  </span>
                );
              },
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
                      { ruleId: row.original.id, body: { enabled } },
                      { onError: (e) => toast.error(apiErrorMessage(e)) },
                    )
                  }
                />
              ),
            },
            {
              header: "",
              id: "actions",
              cell: ({ row }) => (
                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Actions for ${row.original.name}`}
                    >
                      <MoreHorizontalIcon />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end">
                    <DropdownMenuItem
                      onSelect={() => setExcepting(row.original)}
                    >
                      Exceptions
                    </DropdownMenuItem>
                    {row.original.origin === "custom" ? (
                      <DropdownMenuItem
                        onSelect={() => openEditor(row.original)}
                      >
                        Edit
                      </DropdownMenuItem>
                    ) : null}
                    {row.original.origin !== "builtin" ? (
                      <DropdownMenuItem
                        variant="destructive"
                        onSelect={() => setRemoving(row.original)}
                      >
                        {row.original.origin === "custom"
                          ? "Delete"
                          : "Reset to built-in"}
                      </DropdownMenuItem>
                    ) : null}
                  </DropdownMenuContent>
                </DropdownMenu>
              ),
            },
          ]}
        />
      )}
      <RuleEditorDialog
        workspaceId={workspaceId}
        open={editorOpen}
        rule={editing}
        onOpenChange={setEditorOpen}
      />
      <ExceptionsDialog
        workspaceId={workspaceId}
        rule={excepting}
        onOpenChange={(open) => {
          if (!open) setExcepting(null);
        }}
      />
      <AlertDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {removing?.origin === "custom"
                ? `Delete "${removing?.name}"?`
                : `Reset "${removing?.name}" to the built-in?`}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {removing?.origin === "custom"
                ? "The custom rule stops firing. Existing alerts are kept."
                : "The workspace severity, on/off setting and exceptions of this rule are removed."}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => removing && confirmRemove(removing)}
            >
              {removing?.origin === "custom" ? "Delete" : "Reset"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageBody>
  );
}
