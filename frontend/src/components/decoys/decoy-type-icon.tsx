// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import {
  AppWindowIcon,
  BoxIcon,
  BracesIcon,
  CloudIcon,
  DatabaseIcon,
  FileTextIcon,
  KeyRoundIcon,
  LinkIcon,
  type LucideIcon,
  PlugIcon,
  TerminalSquareIcon,
} from "lucide-react";
import type { DecoyType } from "@/client/types.gen";

const ICONS: Record<DecoyType, LucideIcon> = {
  url_canary: LinkIcon,
  api_token: KeyRoundIcon,
  aws_credentials: CloudIcon,
  db_credentials: DatabaseIcon,
  kube_secret: BoxIcon,
  document: FileTextIcon,
  http_app: AppWindowIcon,
  rest_api: BracesIcon,
  ssh_service: TerminalSquareIcon,
  mcp_server: PlugIcon,
};

export function DecoyTypeIcon({
  type,
  className = "size-4",
}: {
  type: DecoyType;
  className?: string;
}) {
  const Icon = ICONS[type];
  return <Icon className={className} />;
}
