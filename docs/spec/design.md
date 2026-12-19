# Decoy design system

Visually aligned with Tracecat: flat, neutral, dense, sidebar app shell,
indigo accent. Rebuilt from shadcn/ui (do not copy Tracecat sources, AGPL).

## Foundations

- Fonts: Inter (`--font-sans`) and JetBrains Mono (`--font-mono`) via
  `next/font/google`.
- Radius: `--radius: 0.5rem`.
- Theme: light and dark via `next-themes` (`class` strategy). Default dark.
- shadcn `components.json`: style `new-york`, base color `neutral`,
  CSS variables on.

## Color tokens (`frontend/src/styles/globals.css`)

Same HSL triplets as Tracecat so the product feels familiar:

```css
:root {
  --background: 0 0% 100%;        --foreground: 0 0% 3.9%;
  --card: 0 0% 100%;              --card-foreground: 0 0% 3.9%;
  --popover: 0 0% 100%;           --popover-foreground: 0 0% 3.9%;
  --primary: 231 58% 64%;         --primary-foreground: 0 0% 100%;
  --secondary: 0 0% 96.1%;        --secondary-foreground: 0 0% 9%;
  --muted: 0 0% 96.1%;            --muted-foreground: 0 0% 45.1%;
  --accent: 0 0% 96.1%;           --accent-foreground: 0 0% 9%;
  --success: 142 76% 36%;         --success-foreground: 0 0% 98%;
  --destructive: 0 84.2% 60.2%;   --destructive-foreground: 0 0% 98%;
  --border: 240 5.9% 90%;         --input: 240 5.9% 90%;
  --ring: 231 58% 64%;
  --sidebar-background: 0 0% 98%; --sidebar-foreground: 240 5.3% 26.1%;
  --sidebar-accent: 240 4.8% 95.9%; --sidebar-border: 220 13% 91%;
  /* Decoy-specific */
  --sev-low: 210 15% 55%;   --sev-medium: 38 92% 50%;
  --sev-high: 24 95% 53%;   --sev-critical: 0 84% 60%;
  --cls-human: 199 89% 48%; --cls-script: 262 83% 58%;
  --cls-agent: 231 58% 64%; --cls-unknown: 0 0% 55%;
}
.dark {
  --background: 0 0% 6.3%;        --foreground: 0 0% 98%;
  --card: 0 0% 6.3%;              --popover: 0 0% 6.3%;
  --primary: 231 58% 64%;
  --secondary: 0 0% 14.9%;        --muted: 0 0% 14.9%;
  --muted-foreground: 0 0% 63.9%; --accent: 0 0% 14.9%;
  --success: 142 70% 50%;         --destructive: 0 62.8% 30.6%;
  --border: 0 0% 14.9%;           --input: 0 0% 14.9%;
  --sidebar-background: 240 5.9% 10%; --sidebar-foreground: 240 4.8% 95.9%;
  --sidebar-accent: 240 3.7% 15.9%;   --sidebar-border: 240 3.7% 15.9%;
}
```

## Layout

- App shell: collapsible left sidebar (shadcn `sidebar`), org/workspace
  switcher at the top, user menu at the bottom, content area with a thin
  controls header (breadcrumb left, actions right), like Tracecat's
  `controls-header`.
- Sidebar groups and lucide icons:
  - Monitor: Overview `LayoutDashboardIcon`, Alerts `BellIcon`,
    Sessions `ActivityIcon`, Attack graph `NetworkIcon`
  - Deception: Decoys `ShieldAlertIcon`, Sensors `RadarIcon`
  - Research: Lab `FlaskConicalIcon`
  - Configure: Integrations `BlocksIcon`, Rules `ListChecksIcon`,
    Settings `SettingsIcon`
- List pages: full-width data table (TanStack Table) with a search input
  and filter chips above it, no card wrapper.
- Settings pages: `size-full overflow-auto` → `container max-w-[1000px]
  space-y-12`, `h2 text-2xl font-semibold tracking-tight` title,
  `text-base text-muted-foreground` subtitle.
- Detail pages: header row (title, badges, actions), then `Tabs`.

## Rules (same as Tracecat)

- Flat: no shadows, no card-on-card nesting, neutral surfaces.
- Sentence case for all copy and labels; never `uppercase` on headings.
- Inputs use the inset focus ring `ring-1 ring-inset ring-ring`.
- Dialogs: `DialogContent size="sm|md|lg|xl"`, `DialogHeader` (title +
  description only), `DialogBody` (scrollable), `DialogFooter` with
  `size="sm"` buttons; no duplicate Cancel button. Add a `size` variant and
  `DialogBody` to the shadcn dialog during scaffolding.
- Color only carries meaning: severity, classification, status, scores.
- Score bars: thin (h-1.5) horizontal bar, track `bg-muted`, fill by band
  (<35 muted, 35–64 medium, 65–84 high, ≥85 critical) with the number
  in mono to the right.
- Classification badge: dot + label, colored with `--cls-*`.
- Agents (AI actors) use `MousePointerClickIcon`; scripts `TerminalIcon`;
  humans `UserIcon`; unknown `CircleHelpIcon`. Do not use `BotIcon`.
- Timestamps: relative with absolute on hover tooltip.
- Mono font for IPs, tokens, IDs, paths, commands.

## shadcn primitives to install

accordion, alert, alert-dialog, avatar, badge, breadcrumb, button, card,
checkbox, collapsible, command, dialog, dropdown-menu, form, hover-card,
input, label, popover, progress, scroll-area, select, separator, sheet,
sidebar, skeleton, sonner, switch, table, tabs, textarea, toggle-group,
tooltip, chart.

## Charts and graph

- Recharts via shadcn `chart`. Events timeseries as stacked area by
  classification; donut for classification mix.
- Attack graph: React Flow (`@xyflow/react`) with dagre auto-layout; node
  styles per node type, edges labeled with relation, minimal chrome.

## Wave 3: dark SOC theme

- Dark is the default and only enforced theme (`next-themes`, system
  detection off). Dark tokens: background `#0b0d12`, panels `#11141b`,
  borders `#1e2330`, muted text `hsl(220 8% 58%)`, accent indigo. Base type is
  13px; section labels use `.section-label` (10px, uppercase, tracked).
- Classification colors: ai_agent violet, script amber, human cyan, unknown
  gray (`--cls-*`; literal hex in `components/threat-map/palette.ts` for
  three.js). Severity: `--sev-*` red/orange/amber.
- Threat map (`/threat-map`): react-globe.gl 3D globe fed by
  `GET /threat-map`: extruded point bars at source countries (height by
  events, color by dominant class), rings on origins with live sessions and
  pulses for sessions seen since the last poll, bottom strip of real
  incidents. Empty and error states sit over the globe.
- Investigation layout (session detail, incident detail `/incidents/{id}`):
  left event cards (22%), center details (38%), right radial graph with
  ring-arc nodes and a time slider (40%). No mock data ships in the UI.
