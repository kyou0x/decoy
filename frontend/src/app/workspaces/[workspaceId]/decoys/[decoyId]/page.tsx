// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { ArrowLeftIcon, RotateCwIcon } from "lucide-react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useState } from "react";
import { toast } from "sonner";
import type { DecoyWithSecret } from "@/client/types.gen";
import { ErrorState, LoadMore } from "@/components/common/error-state";
import { JsonViewer } from "@/components/common/json-viewer";
import { PageBody } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { ArtifactView } from "@/components/decoys/artifact-view";
import { DecoyStatusBadge } from "@/components/decoys/decoy-status-badge";
import { DecoyTypeIcon } from "@/components/decoys/decoy-type-icon";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { eventSummary } from "@/components/sessions/timeline-tab";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  useDecoy,
  useDecoyArtifact,
  useRotateDecoy,
  useUpdateDecoy,
} from "@/hooks/use-decoys";
import { dnsCanaryHost, useDnsSettings } from "@/hooks/use-dns-settings";
import { useEvents, useSessions } from "@/hooks/use-sessions";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage, apiErrorStatus } from "@/lib/api";

function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div className="space-y-0.5">
      <p className="text-xs text-muted-foreground">{label}</p>
      <div className="text-sm">{children}</div>
    </div>
  );
}

export default function DecoyDetailPage() {
  const workspaceId = useWorkspaceId();
  const { decoyId } = useParams<{ decoyId: string }>();
  const router = useRouter();
  const decoy = useDecoy(workspaceId, decoyId);
  const artifact = useDecoyArtifact(workspaceId, decoyId);
  const events = useEvents(workspaceId, { decoyId });
  const sessions = useSessions(workspaceId, { decoyId });
  const update = useUpdateDecoy(workspaceId, decoyId);
  const rotate = useRotateDecoy(workspaceId, decoyId);
  const dnsSettings = useDnsSettings(workspaceId);
  const [rotated, setRotated] = useState<DecoyWithSecret | null>(null);
  const d = decoy.data;

  if (decoy.isLoading) {
    return (
      <PageBody wide>
        <Skeleton className="h-20 w-full" />
        <Skeleton className="h-64 w-full" />
      </PageBody>
    );
  }
  if (decoy.isError) {
    return (
      <PageBody wide>
        <ErrorState
          title={
            apiErrorStatus(decoy.error) === 404 ? "Decoy not found" : undefined
          }
          error={decoy.error}
          onRetry={() => decoy.refetch()}
        />
      </PageBody>
    );
  }
  if (!d) return null;

  const nextStatus = d.status === "active" ? "disabled" : "active";
  const dnsHost = dnsCanaryHost(d.canary_id, dnsSettings.data?.zone);

  return (
    <PageBody wide>
      <div className="space-y-4">
        <Link
          href={`/workspaces/${workspaceId}/decoys`}
          className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
        >
          <ArrowLeftIcon className="size-3" /> Decoys
        </Link>
        <div className="flex flex-wrap items-center gap-3">
          <DecoyTypeIcon type={d.type} className="size-5 text-primary" />
          <h2 className="text-xl font-semibold tracking-tight">{d.name}</h2>
          <DecoyStatusBadge value={d.status} />
          <div className="ml-auto flex gap-2">
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                update.mutate(
                  { status: nextStatus },
                  { onError: (e) => toast.error(apiErrorMessage(e)) },
                )
              }
            >
              {d.status === "active" ? "Disable" : "Enable"}
            </Button>
            <Button
              size="sm"
              variant="outline"
              onClick={() =>
                rotate.mutate(undefined, {
                  onSuccess: setRotated,
                  onError: (e) => toast.error(apiErrorMessage(e)),
                })
              }
            >
              <RotateCwIcon /> Rotate
            </Button>
            <Button
              size="sm"
              variant="destructive"
              onClick={() =>
                update.mutate(
                  { status: "archived" },
                  {
                    onSuccess: () =>
                      router.push(`/workspaces/${workspaceId}/decoys`),
                    onError: (e) => toast.error(apiErrorMessage(e)),
                  },
                )
              }
            >
              Archive
            </Button>
          </div>
        </div>
        <div className="grid gap-4 md:grid-cols-4">
          <Field label="Type">
            <span className="font-mono text-xs">{d.type}</span>
          </Field>
          <Field label="Placement">{d.placement ?? "n/a"}</Field>
          <Field label="Triggers">
            <span className="font-mono text-xs">{d.trigger_count}</span>
          </Field>
          <Field label="Last triggered">
            <RelativeTime value={d.last_triggered_at} />
          </Field>
          <Field label="Canary id">
            <span className="font-mono text-xs">{d.canary_id}</span>
          </Field>
          {d.token_public.url ? (
            <Field label="URL">
              <span className="font-mono text-xs break-all">
                {d.token_public.url}
              </span>
            </Field>
          ) : null}
          {dnsHost ? (
            <Field label="DNS canary">
              <span className="font-mono text-xs break-all">{dnsHost}</span>
            </Field>
          ) : null}
        </div>
      </div>
      <Tabs defaultValue="artifact">
        <TabsList variant="line">
          <TabsTrigger value="artifact">Artifact</TabsTrigger>
          <TabsTrigger value="events">Events</TabsTrigger>
          <TabsTrigger value="sessions">Related sessions</TabsTrigger>
          <TabsTrigger value="config">Config</TabsTrigger>
        </TabsList>
        <TabsContent value="artifact" className="pt-4">
          {artifact.isError ? (
            <ErrorState
              error={artifact.error}
              onRetry={() => artifact.refetch()}
            />
          ) : null}
          {artifact.data ? <ArtifactView artifact={artifact.data} /> : null}
          {artifact.isLoading ? <Skeleton className="h-40 w-full" /> : null}
        </TabsContent>
        <TabsContent value="events" className="space-y-3 pt-4">
          {events.isError ? (
            <ErrorState error={events.error} onRetry={() => events.refetch()} />
          ) : null}
          {events.items.length > 0 ? (
            <ul className="divide-y rounded-md border">
              {events.items.map((e) => (
                <li
                  key={e.id}
                  className="flex items-center gap-3 px-3 py-2 text-sm"
                >
                  <span className="font-mono text-xs">{e.action}</span>
                  <span className="flex-1 truncate font-mono text-xs text-muted-foreground">
                    {eventSummary(e)}
                  </span>
                  <span className="font-mono text-xs">{e.src_ip}</span>
                  <RelativeTime value={e.occurred_at} />
                </li>
              ))}
            </ul>
          ) : null}
          {events.items.length === 0 && !events.isError && !events.isLoading ? (
            <p className="text-sm text-muted-foreground">
              No events recorded for this decoy.
            </p>
          ) : null}
          <LoadMore
            hasNextPage={events.hasNextPage}
            isFetchingNextPage={events.isFetchingNextPage}
            fetchNextPage={() => events.fetchNextPage()}
          />
        </TabsContent>
        <TabsContent value="sessions" className="space-y-3 pt-4">
          {sessions.isError ? (
            <ErrorState
              error={sessions.error}
              onRetry={() => sessions.refetch()}
            />
          ) : null}
          {sessions.items.length > 0 ? (
            <ul className="divide-y rounded-md border">
              {sessions.items.map((s) => (
                <li key={s.id}>
                  <Link
                    href={`/workspaces/${workspaceId}/sessions/${s.id}`}
                    className="flex items-center gap-4 px-3 py-2 hover:bg-muted/50"
                  >
                    <ClassificationBadge value={s.classification} showIcon />
                    <span className="flex-1 font-mono text-xs">
                      {s.src_ips.join(", ")}
                    </span>
                    <ScoreBar score={s.scores.malicious} className="w-40" />
                  </Link>
                </li>
              ))}
            </ul>
          ) : null}
          {sessions.items.length === 0 &&
          !sessions.isError &&
          !sessions.isLoading ? (
            <p className="text-sm text-muted-foreground">
              No sessions have touched this decoy.
            </p>
          ) : null}
          <LoadMore
            hasNextPage={sessions.hasNextPage}
            isFetchingNextPage={sessions.isFetchingNextPage}
            fetchNextPage={() => sessions.fetchNextPage()}
          />
        </TabsContent>
        <TabsContent value="config" className="pt-4">
          <JsonViewer
            value={{ config: d.config, public: d.token_public, tags: d.tags }}
          />
        </TabsContent>
      </Tabs>
      <Dialog
        open={rotated !== null}
        onOpenChange={(o) => !o && setRotated(null)}
      >
        <DialogContent size="lg">
          <DialogHeader>
            <DialogTitle>Decoy rotated</DialogTitle>
            <DialogDescription>
              Replace the previously deployed material.
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            {rotated ? (
              <ArtifactView
                artifact={rotated.artifact}
                secret={rotated.secret}
              />
            ) : null}
          </DialogBody>
          <DialogFooter>
            <Button size="sm" onClick={() => setRotated(null)}>
              Done
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </PageBody>
  );
}
