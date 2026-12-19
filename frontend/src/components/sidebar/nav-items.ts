import {
  ActivityIcon,
  BellIcon,
  BlocksIcon,
  BotIcon,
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
      { title: "Attack graph", slug: "graph", icon: NetworkIcon },
    ],
  },
  {
    label: "Deception",
    items: [
      { title: "Decoys", slug: "decoys", icon: ShieldAlertIcon },
      { title: "Sensors", slug: "sensors", icon: RadarIcon },
      { title: "Agents", slug: "agents", icon: BotIcon },
      { title: "IOCs", slug: "iocs", icon: FingerprintIcon },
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
      { title: "Settings", slug: "settings", icon: SettingsIcon },
    ],
  },
];

export const SECTION_TITLES: Record<string, string> = Object.fromEntries(
  NAV_GROUPS.flatMap((g) => g.items).map((i) => [i.slug, i.title]),
);
