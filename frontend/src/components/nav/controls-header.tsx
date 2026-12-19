// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Fragment } from "react";
import { SECTION_TITLES } from "@/components/sidebar/nav-items";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useMe } from "@/hooks/use-auth";

export function ControlsHeader({ workspaceId }: { workspaceId: string }) {
  const pathname = usePathname();
  const me = useMe();
  const segments = pathname.split("/").filter(Boolean).slice(2);
  const section = segments[0] ?? "overview";
  const detail = segments[1];
  const wsName = me.data?.workspaces.find((w) => w.id === workspaceId)?.name;
  const base = `/workspaces/${workspaceId}`;

  return (
    <header className="flex h-11 shrink-0 items-center gap-2 border-b px-3">
      <SidebarTrigger className="-ml-1" />
      <Separator orientation="vertical" className="mr-1 h-4" />
      <Breadcrumb>
        <BreadcrumbList>
          <BreadcrumbItem className="text-muted-foreground">
            {wsName ?? "Workspace"}
          </BreadcrumbItem>
          <BreadcrumbSeparator />
          {detail ? (
            <Fragment>
              <BreadcrumbItem>
                <BreadcrumbLink asChild>
                  <Link href={`${base}/${section}`}>
                    {SECTION_TITLES[section] ?? section}
                  </Link>
                </BreadcrumbLink>
              </BreadcrumbItem>
              <BreadcrumbSeparator />
              <BreadcrumbItem>
                <BreadcrumbPage className="font-mono text-xs">
                  {detail.slice(0, 8)}
                </BreadcrumbPage>
              </BreadcrumbItem>
            </Fragment>
          ) : (
            <BreadcrumbItem>
              <BreadcrumbPage>
                {SECTION_TITLES[section] ?? section}
              </BreadcrumbPage>
            </BreadcrumbItem>
          )}
        </BreadcrumbList>
      </Breadcrumb>
    </header>
  );
}
