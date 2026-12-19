// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import {
  ActivityIcon,
  BellIcon,
  BlocksIcon,
  BotIcon,
  BotMessageSquareIcon,
  ContainerIcon,
  CrosshairIcon,
  FingerprintIcon,
  FlaskConicalIcon,
  GlobeIcon,
  LayoutDashboardIcon,
  ListChecksIcon,
  type LucideIcon,
  NetworkIcon,
  PlugIcon,
  RadarIcon,
  SettingsIcon,
  ShieldAlertIcon,
  ShieldQuestionIcon,
  SirenIcon,
  UserCheckIcon,
  WaypointsIcon,
} from "lucide-react";

export type NavItem = { title: string; slug: string; icon: LucideIcon };
export type NavGroup = { label: string; items: NavItem[] };

export const NAV_GROUPS: NavGroup[] = [
  {
    label: "Monitor",
    items: [
      { title: "Threat map", slug: "threat-map", icon: GlobeIcon },
      { title: "Overview", slug: "overview", icon: LayoutDashboardIcon },
      { title: "Alerts", slug: "alerts", icon: BellIcon },
      { title: "Incidents", slug: "incidents", icon: SirenIcon },
      { title: "Sessions", slug: "sessions", icon: ActivityIcon },
      { title: "Operations", slug: "operations", icon: WaypointsIcon },
      { title: "Hunts", slug: "hunts", icon: CrosshairIcon },
      { title: "Attack graph", slug: "graph", icon: NetworkIcon },
      { title: "AI findings", slug: "ai-findings", icon: ShieldQuestionIcon },
    ],
  },
  {
    label: "Deception",
    items: [
      { title: "Decoys", slug: "decoys", icon: ShieldAlertIcon },
      { title: "Sensors", slug: "sensors", icon: RadarIcon },
      { title: "Agents", slug: "agents", icon: BotIcon },
      { title: "IOCs", slug: "iocs", icon: FingerprintIcon },
      { title: "Honeynet", slug: "honeynet", icon: ContainerIcon },
    ],
  },
  {
    label: "Research",
    items: [{ title: "Lab", slug: "lab", icon: FlaskConicalIcon }],
  },
  {
    label: "Configure",
    items: [
      { title: "Integrations", slug: "integrations", icon: BlocksIcon },
      { title: "Connectors", slug: "connectors", icon: PlugIcon },
      { title: "Rules", slug: "rules", icon: ListChecksIcon },
      { title: "Known actors", slug: "known-actors", icon: UserCheckIcon },
      {
        title: "Internal agents",
        slug: "internal-agents",
        icon: BotMessageSquareIcon,
      },
      { title: "Settings", slug: "settings", icon: SettingsIcon },
    ],
  },
];

export const SECTION_TITLES: Record<string, string> = Object.fromEntries(
  NAV_GROUPS.flatMap((g) => g.items).map((i) => [i.slug, i.title]),
);
