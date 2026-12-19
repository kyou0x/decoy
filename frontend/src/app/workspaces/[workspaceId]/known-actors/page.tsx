// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { MoreHorizontalIcon, PlusIcon, UserCheckIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type { KnownActorRead, KnownActorSaved } from "@/client/types.gen";
import { EmptyState } from "@/components/common/empty-state";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DataTable } from "@/components/data-table/data-table";
import {
  AttestationKeyDialog,
  KnownActorDialog,
  POLICY_META,
} from "@/components/known-actors/known-actor-dialog";
import { WorkspacePolicies } from "@/components/known-actors/workspace-policies";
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
import {
  useDeleteKnownActor,
  useKnownActors,
  useRotateKnownActorKey,
  useSaveKnownActor,
} from "@/hooks/use-known-actors";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";
import { absolute, relative } from "@/lib/format";

const DAY = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

function criteria(a: KnownActorRead): string[] {
  const m = a.match;
  const out: string[] = [];
  if (m.cidrs?.length) out.push(m.cidrs.join(", "));
  if (m.user_agents?.length) out.push(`UA: ${m.user_agents.join(", ")}`);
  if (m.ja4h?.length) out.push(`JA4H: ${m.ja4h.length}`);
  if (m.attestation) out.push("attested");
  const w = m.time_window;
  if (w) {
    const days = (w.days ?? []).map((d) => DAY[d]).join(",");
    const hours =
      (w.start ?? "00:00") === (w.end ?? "00:00")
        ? "all day"
        : `${w.start}-${w.end} UTC`;
    out.push(`${days} ${hours}`);
  }
  return out;
}

function expired(a: KnownActorRead): boolean {
  return a.expires_at !== null && new Date(a.expires_at) <= new Date();
}

export default function KnownActorsPage() {
  const workspaceId = useWorkspaceId();
  const actors = useKnownActors(workspaceId);
  const save = useSaveKnownActor(workspaceId);
  const rotate = useRotateKnownActorKey(workspaceId);
  const remove = useDeleteKnownActor(workspaceId);
  const [editing, setEditing] = useState<KnownActorRead | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [removing, setRemoving] = useState<KnownActorRead | null>(null);
  const [rotated, setRotated] = useState<KnownActorSaved | null>(null);

  function openEditor(a: KnownActorRead | null) {
    setEditing(a);
    setEditorOpen(true);
  }

  return (
    <PageBody wide>
      <PageHeader
        title="Known actors"
        description="Internal automation and authorized testers. Their recon is suppressed, downgraded or tagged; using a decoy always alerts."
        actions={
          <Button size="sm" onClick={() => openEditor(null)}>
            <PlusIcon /> New known actor
          </Button>
        }
      />
      <WorkspacePolicies workspaceId={workspaceId} />
      {actors.isError ? (
        <ErrorState error={actors.error} onRetry={() => actors.refetch()} />
      ) : actors.isLoading ? (
        <TableSkeleton />
      ) : (
        <DataTable
          data={(actors.data ?? []).filter(
            (a) => a.policy !== "internal_agent",
          )}
          empty={
            <EmptyState
              icon={UserCheckIcon}
              title="No known actors"
              description="Add your vulnerability scanners, attack surface tools or pentest team so their sessions stop paging."
            />
          }
          columns={[
            {
              header: "Actor",
              id: "actor",
              cell: ({ row }) => (
                <div className="space-y-0.5">
                  <p className="flex items-center gap-2 font-medium">
                    {row.original.name}
                    {expired(row.original) ? (
                      <Badge variant="secondary">expired</Badge>
                    ) : null}
                  </p>
                  <p
                    className="line-clamp-1 max-w-md text-xs text-muted-foreground"
                    title={row.original.description}
                  >
                    {row.original.description}
                  </p>
                </div>
              ),
            },
            {
              header: "Policy",
              id: "policy",
              cell: ({ row }) => (
                <Badge
                  variant="outline"
                  title={POLICY_META[row.original.policy].hint}
                >
                  {POLICY_META[row.original.policy].label}
                </Badge>
              ),
            },
            {
              header: "Matches when",
              id: "match",
              cell: ({ row }) => (
                <div className="flex max-w-md flex-wrap gap-1">
                  {criteria(row.original).map((c) => (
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
              header: "Expires",
              id: "expires",
              cell: ({ row }) => (
                <span className="text-xs text-muted-foreground">
                  {row.original.expires_at
                    ? absolute(row.original.expires_at)
                    : "never"}
                </span>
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
      <KnownActorDialog
        workspaceId={workspaceId}
        open={editorOpen}
        actor={editing}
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
              New sessions from this actor alert normally. Existing alerts keep
              their status; suppressed ones reopen when their session sees new
              activity.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() =>
                removing &&
                remove.mutate(removing.id, {
                  onSuccess: () => toast.success("Known actor deleted"),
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
