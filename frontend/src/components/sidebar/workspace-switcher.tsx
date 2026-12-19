// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { CheckIcon, ChevronsUpDownIcon } from "lucide-react";
import { useParams, usePathname, useRouter } from "next/navigation";
import { DecoyLogo } from "@/components/brand/decoy-logo";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { useMe } from "@/hooks/use-auth";

export function WorkspaceSwitcher() {
  const me = useMe();
  const router = useRouter();
  const pathname = usePathname();
  const params = useParams<{ workspaceId: string }>();
  const workspaces = me.data?.workspaces ?? [];
  const orgs = me.data?.memberships ?? [];
  const current = workspaces.find((w) => w.id === params.workspaceId);
  const org = orgs.find((o) => o.organization_id === current?.organization_id);
  const section = pathname.split("/")[3] ?? "overview";

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              className="data-[state=open]:bg-sidebar-accent"
            >
              <DecoyLogo className="size-8 shrink-0" />
              <div className="grid flex-1 text-left text-sm leading-tight">
                <span className="truncate font-medium">
                  {current?.name ?? "Workspace"}
                </span>
                <span className="truncate text-xs text-muted-foreground">
                  {org?.organization_name ?? "Organization"}
                </span>
              </div>
              <ChevronsUpDownIcon className="ml-auto size-4" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent className="w-64" align="start">
            {orgs.map((o) => (
              <div key={o.organization_id}>
                <DropdownMenuLabel className="text-xs text-muted-foreground">
                  {o.organization_name}
                </DropdownMenuLabel>
                {workspaces
                  .filter((w) => w.organization_id === o.organization_id)
                  .map((w) => (
                    <DropdownMenuItem
                      key={w.id}
                      onSelect={() =>
                        router.push(`/workspaces/${w.id}/${section}`)
                      }
                    >
                      {w.name}
                      {w.id === params.workspaceId ? (
                        <CheckIcon className="ml-auto size-4" />
                      ) : null}
                    </DropdownMenuItem>
                  ))}
                <DropdownMenuSeparator />
              </div>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
