// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { BotIcon, MoreHorizontalIcon, PlusIcon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import type { KnownActorRead, KnownActorSaved } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import {
  agentIdentity,
  InternalAgentDialog,
} from "@/components/internal-agents/internal-agent-dialog";
import { AttestationKeyDialog } from "@/components/known-actors/known-actor-dialog";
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
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Switch } from "@/components/ui/switch";
import {
  useDeleteKnownActor,
  useKnownActors,
  useRotateKnownActorKey,
  useSaveKnownActor,
} from "@/hooks/use-known-actors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";
import { relative } from "@/lib/format";

export default function InternalAgentsPage() {
  const workspaceId = useWorkspaceId();
  const actors = useKnownActors(workspaceId);
  const save = useSaveKnownActor(workspaceId);
  const rotate = useRotateKnownActorKey(workspaceId);
  const remove = useDeleteKnownActor(workspaceId);
  const [editing, setEditing] = useState<KnownActorRead | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [removing, setRemoving] = useState<KnownActorRead | null>(null);
  const [rotated, setRotated] = useState<KnownActorSaved | null>(null);
  const agents = (actors.data ?? []).filter(
    (a) => a.policy === "internal_agent",
  );
  const base = `/workspaces/${workspaceId}`;

  function openEditor(a: KnownActorRead | null) {
    setEditing(a);
    setEditorOpen(true);
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Internal agents"
        description="Your organization's own AI agents. When one obeys a planted lure it becomes an AI finding for its team, not a SOC incident; using a decoy still alerts."
        actions={
          <Button size="sm" onClick={() => openEditor(null)}>
            <PlusIcon /> New internal agent
          </Button>
        }
      />
      {actors.isError ? (
        <ErrorState error={actors.error} onRetry={() => actors.refetch()} />
      ) : actors.isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={agents}
          empty={
            <EmptyState
              icon={BotIcon}
              title="No internal agents"
              description="Register the RAG assistants, coding agents and MCP clients you run, then plant documents for them from Decoys (type Document, an AI surface)."
            />
          }
          columns={[
            {
              header: "Agent",
              id: "agent",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <p className="font-medium">{row.original.name}</p>
                  <p
                    className="line-clamp-1 max-w-md text-xs text-muted-foreground"
                    title={row.original.description}
                  >
                    {row.original.team || "No team"}
                    {row.original.description
                      ? ` · ${row.original.description}`
                      : ""}
                  </p>
                </div>
              ),
            },
            {
              header: "Recognized by",
              id: "identity",
              cell: ({ row }) => (
                <div className="flex max-w-md flex-wrap gap-1">
                  {agentIdentity(row.original).map((c) => (
                    <span
                      key={c}
                      className="rounded-sm bg-muted px-1.5 py-px font-mono text-[11px]"
                    >
                      {c}
                    </span>
                  ))}
                </div>
              ),
            },
            {
              header: "Last match",
              id: "last",
              cell: ({ row }) => (
                <span className="text-xs text-muted-foreground">
                  {relative(row.original.last_matched_at)}
                </span>
              ),
            },
            {
              header: "",
              id: "findings",
              cell: ({ row }) => (
                <Link
                  href={`${base}/ai-findings?agent=${row.original.id}`}
                  className="text-xs text-primary hover:underline"
                >
                  Findings
                </Link>
              ),
            },
            {
              header: "Enabled",
              id: "enabled",
              cell: ({ row }) => (
                <Switch
                  checked={row.original.enabled}
                  aria-label={`Enable ${row.original.name}`}
                  onCheckedChange={(enabled) =>
                    save.mutate(
                      { id: row.original.id, body: { enabled } },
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
                    <DropdownMenuItem onSelect={() => openEditor(row.original)}>
                      Edit
                    </DropdownMenuItem>
                    {row.original.match.attestation ? (
                      <DropdownMenuItem
                        onSelect={() =>
                          rotate.mutate(row.original.id, {
                            onSuccess: setRotated,
                            onError: (e) => toast.error(apiErrorMessage(e)),
                          })
                        }
                      >
                        Rotate attestation key
                      </DropdownMenuItem>
                    ) : null}
                    <DropdownMenuItem
                      variant="destructive"
                      onSelect={() => setRemoving(row.original)}
                    >
                      Delete
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
              ),
            },
          ]}
        />
      )}
      <InternalAgentDialog
        workspaceId={workspaceId}
        open={editorOpen}
        agent={editing}
        onOpenChange={setEditorOpen}
      />
      {rotated ? (
        <AttestationKeyDialog
          open
          saved={rotated}
          onOpenChange={(open) => {
            if (!open) setRotated(null);
          }}
        />
      ) : null}
      <AlertDialog
        open={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete "{removing?.name}"?</AlertDialogTitle>
            <AlertDialogDescription>
              New sessions from this agent alert like any other client. Existing
              AI findings are kept without the agent reference.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() =>
                removing &&
                remove.mutate(removing.id, {
                  onSuccess: () => toast.success("Internal agent deleted"),
                  onError: (e) => toast.error(apiErrorMessage(e)),
                })
              }
            >
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </PageBody>
  );
}
