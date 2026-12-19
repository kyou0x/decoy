// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { PlusIcon, Trash2Icon } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import type { ApiKeyCreated, MemberRole } from "@/client/types.gen";
import { ErrorState } from "@/components/common/error-state";
import { PageBody, PageHeader } from "@/components/common/page-header";
import { RelativeTime } from "@/components/common/relative-time";
import {
  SecretCallout,
  ShownOnceWarning,
} from "@/components/common/secret-callout";
import { TableSkeleton } from "@/components/common/table-skeleton";
import { DnsZoneCard } from "@/components/settings/dns-zone-card";
import { LuresTab } from "@/components/settings/lures-tab";
import { PrivacyTab } from "@/components/settings/privacy-tab";
import { Badge } from "@/components/ui/badge";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useMe } from "@/hooks/use-auth";
import {
  useAddMember,
  useApiKeys,
  useCreateApiKey,
  useMembers,
  useRemoveMember,
  useRevokeApiKey,
} from "@/hooks/use-settings";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { apiErrorMessage } from "@/lib/api";

function Section({
  title,
  description,
  actions,
  children,
}: {
  title: string;
  description: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}) {
  return (
    <section className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h3 className="text-lg font-semibold tracking-tight">{title}</h3>
          <p className="text-sm text-muted-foreground">{description}</p>
        </div>
        {actions}
      </div>
      {children}
    </section>
  );
}

function MembersSection({ workspaceId }: { workspaceId: string }) {
  const members = useMembers(workspaceId);
  const add = useAddMember(workspaceId);
  const remove = useRemoveMember(workspaceId);
  const [open, setOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<MemberRole>("analyst");

  return (
    <Section
      title="Members"
      description="People with access to this organization's workspaces."
      actions={
        <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
          <PlusIcon /> Add member
        </Button>
      }
    >
      {members.isError ? (
        <ErrorState error={members.error} onRetry={() => members.refetch()} />
      ) : members.isLoading ? (
        <TableSkeleton rows={2} />
      ) : (
        <ul className="divide-y rounded-md border">
          {(members.data ?? []).map((m) => (
            <li key={m.user_id} className="flex items-center gap-4 px-4 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium">{m.name}</p>
                <p className="text-xs text-muted-foreground">{m.email}</p>
              </div>
              <Badge variant="outline">{m.role}</Badge>
              <Button
                size="icon-sm"
                variant="ghost"
                aria-label="Remove member"
                onClick={() =>
                  remove.mutate(m.user_id, {
                    onError: (e) => toast.error(apiErrorMessage(e)),
                  })
                }
              >
                <Trash2Icon />
              </Button>
            </li>
          ))}
        </ul>
      )}
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent size="sm">
          <DialogHeader>
            <DialogTitle>Add member</DialogTitle>
            <DialogDescription>
              The user must already have an account.
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            <div className="space-y-1.5">
              <Label htmlFor="member-email">Email</Label>
              <Input
                id="member-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>Role</Label>
              <Select
                value={role}
                onValueChange={(v) => setRole(v as MemberRole)}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="admin">Admin</SelectItem>
                  <SelectItem value="analyst">Analyst</SelectItem>
                  <SelectItem value="viewer">Viewer</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </DialogBody>
          <DialogFooter>
            <Button
              size="sm"
              disabled={!email || add.isPending}
              onClick={() =>
                add.mutate(
                  { email, role },
                  {
                    onSuccess: () => {
                      setOpen(false);
                      setEmail("");
                    },
                    onError: (e) => toast.error(apiErrorMessage(e)),
                  },
                )
              }
            >
              Add
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Section>
  );
}

function ApiKeysSection({ workspaceId }: { workspaceId: string }) {
  const keys = useApiKeys(workspaceId);
  const create = useCreateApiKey(workspaceId);
  const revoke = useRevokeApiKey(workspaceId);
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [created, setCreated] = useState<ApiKeyCreated | null>(null);

  function close(next: boolean) {
    setOpen(next);
    if (!next) {
      setCreated(null);
      setName("");
    }
  }

  return (
    <Section
      title="API keys"
      description="Keys act with analyst permissions; use them for automation and the MCP server."
      actions={
        <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
          <PlusIcon /> Create key
        </Button>
      }
    >
      {keys.isError ? (
        <ErrorState error={keys.error} onRetry={() => keys.refetch()} />
      ) : keys.isLoading ? (
        <TableSkeleton rows={2} />
      ) : (keys.data ?? []).length === 0 ? (
        <p className="rounded-md border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
          No API keys yet.
        </p>
      ) : (
        <ul className="divide-y rounded-md border">
          {(keys.data ?? []).map((k) => (
            <li key={k.id} className="flex items-center gap-4 px-4 py-2.5">
              <div className="min-w-0 flex-1">
                <p className="text-sm font-medium">{k.name}</p>
                <p className="font-mono text-xs text-muted-foreground">
                  {k.prefix}...
                </p>
              </div>
              <span className="text-xs">
                {k.revoked_at ? (
                  "Revoked"
                ) : (
                  <>
                    Used <RelativeTime value={k.last_used_at} />
                  </>
                )}
              </span>
              {!k.revoked_at ? (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() =>
                    revoke.mutate(k.id, {
                      onError: (e) => toast.error(apiErrorMessage(e)),
                    })
                  }
                >
                  Revoke
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      <Dialog open={open} onOpenChange={close}>
        <DialogContent size="md">
          <DialogHeader>
            <DialogTitle>
              {created ? "API key created" : "Create API key"}
            </DialogTitle>
            <DialogDescription>
              {created
                ? "Store it somewhere safe."
                : "Name the key after what will use it."}
            </DialogDescription>
          </DialogHeader>
          <DialogBody>
            {created ? (
              <>
                <ShownOnceWarning what="API key" />
                <SecretCallout label="Key" value={created.key} />
              </>
            ) : (
              <div className="space-y-1.5">
                <Label htmlFor="key-name">Name</Label>
                <Input
                  id="key-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            {created ? (
              <Button size="sm" onClick={() => close(false)}>
                Done
              </Button>
            ) : (
              <Button
                size="sm"
                disabled={!name || create.isPending}
                onClick={() =>
                  create.mutate(name, {
                    onSuccess: setCreated,
                    onError: (e) => toast.error(apiErrorMessage(e)),
                  })
                }
              >
                Create
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Section>
  );
}

export default function SettingsPage() {
  const workspaceId = useWorkspaceId();
  const me = useMe();
  const ws = me.data?.workspaces.find((w) => w.id === workspaceId);
  const org = me.data?.memberships.find(
    (m) => m.organization_id === ws?.organization_id,
  );

  const canEdit = org?.role === "admin" || org?.role === "owner";

  return (
    <PageBody>
      <PageHeader
        title="Settings"
        description="Workspace, members and API access."
      />
      <Tabs defaultValue="general" className="space-y-6">
        <TabsList>
          <TabsTrigger value="general">General</TabsTrigger>
          <TabsTrigger value="lures">Lures</TabsTrigger>
          <TabsTrigger value="privacy">Privacy</TabsTrigger>
        </TabsList>
        <TabsContent value="general" className="space-y-8">
          <Section
            title="Workspace"
            description="Basic details for this workspace."
          >
            <div className="grid gap-4 md:grid-cols-3">
              <div className="space-y-1">
                <p className="text-xs text-muted-foreground">Name</p>
                <p className="text-sm">{ws?.name ?? "..."}</p>
              </div>
              <div className="space-y-1">
                <p className="text-xs text-muted-foreground">Slug</p>
                <p className="font-mono text-sm">{ws?.slug ?? "..."}</p>
              </div>
              <div className="space-y-1">
                <p className="text-xs text-muted-foreground">Organization</p>
                <p className="text-sm">
                  {org?.organization_name ?? "..."}{" "}
                  {org ? <Badge variant="outline">{org.role}</Badge> : null}
                </p>
              </div>
            </div>
            <p className="text-sm text-muted-foreground">
              Detection rules are managed on the{" "}
              <Link
                className="text-primary hover:underline"
                href={`/workspaces/${workspaceId}/rules`}
              >
                Rules page
              </Link>
              .
            </p>
            <DnsZoneCard workspaceId={workspaceId} canEdit={canEdit} />
          </Section>
          <MembersSection workspaceId={workspaceId} />
          <ApiKeysSection workspaceId={workspaceId} />
        </TabsContent>
        <TabsContent value="lures">
          <LuresTab workspaceId={workspaceId} canEdit={canEdit} />
        </TabsContent>
        <TabsContent value="privacy">
          <PrivacyTab workspaceId={workspaceId} canEdit={canEdit} />
        </TabsContent>
      </Tabs>
    </PageBody>
  );
}
