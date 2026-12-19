// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import { ControlsHeader } from "@/components/nav/controls-header";
import { WorkspaceGuard } from "@/components/nav/workspace-guard";
import { AppSidebar } from "@/components/sidebar/app-sidebar";
import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { TooltipProvider } from "@/components/ui/tooltip";

export default async function WorkspaceLayout({
  children,
  params,
}: {
  children: React.ReactNode;
  params: Promise<{ workspaceId: string }>;
}) {
  const { workspaceId } = await params;
  return (
    <TooltipProvider>
      <SidebarProvider>
        <AppSidebar workspaceId={workspaceId} />
        <SidebarInset className="h-svh overflow-hidden">
          <ControlsHeader workspaceId={workspaceId} />
          <div className="min-h-0 flex-1">
            <WorkspaceGuard workspaceId={workspaceId}>
              {children}
            </WorkspaceGuard>
          </div>
        </SidebarInset>
      </SidebarProvider>
    </TooltipProvider>
  );
}
