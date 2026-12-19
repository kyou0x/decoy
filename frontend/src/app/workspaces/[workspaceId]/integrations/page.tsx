// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { PlusIcon, SendIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";
import type { IntegrationRead, IntegrationType } from "@/client/types.gen";
import { SeverityBadge } from "@/components/alerts/severity-badge";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import { CardSkeleton } from "@/components/common/table-skeleton";
import {
  INTEGRATION_META,
  IntegrationDialog,
} from "@/components/integrations/integration-dialog";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  useDeleteIntegration,
  useIntegrations,
  useTestIntegration,
  useUpdateIntegration,
} from "@/hooks/use-integrations";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

const TYPES: IntegrationType[] = ["slack", "webhook", "splunk_hec", "syslog"];

export default function IntegrationsPage() {
  const workspaceId = useWorkspaceId();
  const integrations = useIntegrations(workspaceId);
  const { data, isLoading } = integrations;
  const test = useTestIntegration(workspaceId);
  const update = useUpdateIntegration(workspaceId);
  const del = useDeleteIntegration(workspaceId);
  const [dialog, setDialog] = useState<{
    type: IntegrationType;
    existing: IntegrationRead | null;
  } | null>(null);

  function runTest(i: IntegrationRead) {
    test.mutate(i.id, {
      onSuccess: (r) =>
        r.status === "success"
          ? toast.success(`Test delivered in ${r.latency_ms} ms`)
          : toast.error(`Test failed: ${r.detail}`),
      onError: (e) => toast.error(apiErrorMessage(e)),
    });
  }

  return (
    <PageBody>
      <PageHeader
        title="Integrations"
        description="Send alerts to the tools your team already uses."
      />
      {integrations.isError ? (
        <ErrorState
          error={integrations.error}
          onRetry={() => integrations.refetch()}
        />
      ) : isLoading ? (
        <CardSkeleton className="h-48 w-full" />
      ) : (
        <div className="space-y-8">
          {TYPES.map((type) => {
            const meta = INTEGRATION_META[type];
            const items = (data ?? []).filter((i) => i.type === type);
            return (
              <section key={type} className="space-y-3">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="text-sm font-medium">{meta.title}</h3>
                    <p className="text-sm text-muted-foreground">
                      {meta.description}
                    </p>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => setDialog({ type, existing: null })}
                  >
                    <PlusIcon /> Add
                  </Button>
                </div>
                {items.length > 0 ? (
                  <ul className="divide-y rounded-md border">
                    {items.map((i) => (
                      <li
                        key={i.id}
                        className="flex items-center gap-4 px-4 py-3"
                      >
                        <div className="min-w-0 flex-1 space-y-0.5">
                          <p className="text-sm font-medium">{i.name}</p>
                          <p className="flex items-center gap-2 text-xs text-muted-foreground">
                            Min severity{" "}
                            <SeverityBadge value={i.min_severity} />
                            {i.last_status ? (
                              <span
                                className={
                                  i.last_status === "success"
                                    ? "text-success"
                                    : "text-destructive"
                                }
                              >
                                {i.last_status === "success"
                                  ? "Last delivery ok"
                                  : (i.last_error ??
                                    "Last delivery failed")}{" "}
                                <RelativeTime value={i.last_status_at} />
                              </span>
                            ) : null}
                          </p>
                        </div>
                        <Switch
                          checked={i.enabled}
                          onCheckedChange={(enabled) =>
                            update.mutate(
                              { id: i.id, body: { enabled } },
                              {
                                onError: (e) => toast.error(apiErrorMessage(e)),
                              },
                            )
                          }
                        />
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => runTest(i)}
                          disabled={test.isPending}
                        >
                          <SendIcon /> Test
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setDialog({ type, existing: i })}
                        >
                          Configure
                        </Button>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          aria-label="Delete integration"
                          onClick={() =>
                            del.mutate(i.id, {
                              onError: (e) => toast.error(apiErrorMessage(e)),
                            })
                          }
                        >
                          <Trash2Icon />
                        </Button>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
                    Not configured.
                  </p>
                )}
              </section>
            );
          })}
        </div>
      )}
      {dialog ? (
        <IntegrationDialog
          workspaceId={workspaceId}
          type={dialog.type}
          existing={dialog.existing}
          open
          onOpenChange={(o) => !o && setDialog(null)}
        />
      ) : null}
    </PageBody>
  );
}
