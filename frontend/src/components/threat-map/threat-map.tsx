"use client";

import {
  ArrowRightIcon,
  CrosshairIcon,
  GlobeIcon,
  PauseIcon,
  PlayIcon,
  RadioIcon,
  SearchIcon,
  ShieldAlertIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import type { Classification } from "@/client/types.gen";
import { DemoBadge } from "@/components/common/demo-badge";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { MOCK_INCIDENTS, MOCK_SITES, type MockIncident } from "@/lib/mock";
import { cn } from "@/lib/utils";
import { CLS_HEX, hexAlpha, SEV_HEX } from "./palette";
import type { GlobePulse } from "./threat-globe";

const ThreatGlobe = dynamic(() => import("./threat-globe"), {
  ssr: false,
  loading: () => (
    <div className="absolute inset-0 grid place-items-center">
      <div className="size-[420px] animate-pulse rounded-full bg-[radial-gradient(circle,#1b2a4d55,transparent_70%)]" />
    </div>
  ),
});

const WINDOWS = [
  { key: "1h", ms: 3600_000 },
  { key: "24h", ms: 86400_000 },
  { key: "30d", ms: 30 * 86400_000 },
] as const;

const CLASSES: { key: Classification; label: string }[] = [
  { key: "ai_agent", label: "AI agent" },
  { key: "script", label: "Script" },
  { key: "human", label: "Human" },
  { key: "unknown", label: "Unknown" },
];

const CLS_LABEL: Record<Classification, string> = {
  ai_agent: "AI agent",
  script: "Script",
  human: "Human",
  unknown: "Unknown",
  background_noise: "Background noise",
};

// Mock live activity, phrased per actor class.
const ACTIONS: Record<Classification, string[]> = {
  ai_agent: [
    "followed instruction canary",
    "enumerated MCP tools/list",
    "replayed decoy AWS key",
    "LLM-paced API crawl",
    "read planted runbook",
    "retried with adapted payload",
  ],
  script: [
    "port sweep 1-1024",
    "credential stuffing burst",
    "path brute force /admin*",
    "banner grab on decoy",
  ],
  human: [
    "interactive shell: whoami",
    "manual login on bastion decoy",
    "opened decoy wiki page",
    "typed sudo -l",
  ],
  unknown: ["canary URL fetched", "single probe on decoy"],
  background_noise: ["internet-wide banner scan", "research crawler fetched /"],
};

const FLAG: Record<string, string> = {
  NL: "Netherlands",
  RU: "Russia",
  CN: "China",
  VN: "Vietnam",
  TR: "Turkey",
  KR: "South Korea",
  CO: "Colombia",
  NG: "Nigeria",
  CA: "Canada",
  ID: "Indonesia",
  IN: "India",
  ZA: "South Africa",
};

type FeedItem = {
  key: string;
  at: Date;
  incident: MockIncident;
  action: string;
};

function pick<T>(arr: T[], n: number): T {
  return arr[n % arr.length];
}

function useLiveFeed(incidents: MockIncident[], running: boolean) {
  const [feed, setFeed] = useState<FeedItem[]>([]);
  const [pulses, setPulses] = useState<GlobePulse[]>([]);
  const seq = useRef(0);

  useEffect(() => {
    if (incidents.length === 0) {
      setFeed([]);
      return;
    }
    // Seed with recent history so the panel is never empty.
    const now = Date.now();
    setFeed(
      Array.from({ length: 9 }, (_, k) => {
        const inc = pick(incidents, k * 7 + 3);
        return {
          key: `seed-${k}`,
          at: new Date(now - (k + 1) * 23_000),
          incident: inc,
          action: pick(ACTIONS[inc.classification], k),
        };
      }),
    );
  }, [incidents]);

  useEffect(() => {
    if (!running || incidents.length === 0) return;
    const t = setInterval(() => {
      seq.current += 1;
      const n = seq.current;
      const weighted = [...incidents].sort((a, b) => b.score - a.score);
      const inc = pick(weighted, (n * 5) % (n % 3 === 0 ? 3 : weighted.length));
      const site = MOCK_SITES.find((s) => s.id === inc.siteId);
      const item: FeedItem = {
        key: `live-${n}`,
        at: new Date(),
        incident: inc,
        action: pick(ACTIONS[inc.classification], n),
      };
      setFeed((f) => [item, ...f].slice(0, 30));
      const color = CLS_HEX[inc.classification];
      const fresh: GlobePulse[] = [
        { key: `o-${n}`, lat: inc.origin.lat, lng: inc.origin.lng, color },
      ];
      if (site) {
        fresh.push({ key: `s-${n}`, lat: site.lat, lng: site.lng, color });
      }
      setPulses((p) => [...p, ...fresh]);
      setTimeout(() => {
        setPulses((p) => p.filter((x) => !fresh.includes(x)));
      }, 2600);
    }, 2200);
    return () => clearInterval(t);
  }, [incidents, running]);

  return { feed, pulses };
}

function Panel({
  title,
  icon,
  children,
  className,
  right,
}: {
  title: string;
  icon?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  right?: React.ReactNode;
}) {
  return (
    <section
      className={cn(
        "pointer-events-auto rounded-lg border border-white/[0.07] bg-[#0b0f17]/80 shadow-[0_8px_32px_#0009] backdrop-blur-md",
        className,
      )}
    >
      <header className="flex items-center gap-2 border-b border-white/[0.06] px-3 py-2">
        {icon}
        <h3 className="section-label">{title}</h3>
        <div className="ml-auto">{right}</div>
      </header>
      {children}
    </section>
  );
}

function Stat({
  label,
  value,
  hint,
  color,
}: {
  label: string;
  value: string | number;
  hint?: string;
  color?: string;
}) {
  return (
    <div className="rounded-md border border-white/[0.06] bg-white/[0.02] px-2.5 py-2">
      <div className="text-[10px] tracking-wide text-muted-foreground uppercase">
        {label}
      </div>
      <div
        className="mt-0.5 font-mono text-xl leading-none font-semibold tabular-nums"
        style={color ? { color } : undefined}
      >
        {value}
      </div>
      {hint ? (
        <div className="mt-1 text-[10px] text-muted-foreground">{hint}</div>
      ) : null}
    </div>
  );
}

function ScoreRing({ value, color }: { value: number; color: string }) {
  const r = 20;
  const c = 2 * Math.PI * r;
  return (
    <svg
      width="52"
      height="52"
      viewBox="0 0 52 52"
      className="shrink-0"
      role="img"
      aria-label={`Score ${value}`}
    >
      <circle
        cx="26"
        cy="26"
        r={r}
        stroke="#ffffff12"
        strokeWidth="4"
        fill="none"
      />
      <circle
        cx="26"
        cy="26"
        r={r}
        stroke={color}
        strokeWidth="4"
        fill="none"
        strokeLinecap="round"
        strokeDasharray={`${(value / 100) * c} ${c}`}
        transform="rotate(-90 26 26)"
        style={{ filter: `drop-shadow(0 0 4px ${color})` }}
      />
      <text
        x="26"
        y="30"
        textAnchor="middle"
        className="fill-foreground font-mono text-[12px] font-semibold"
      >
        {value}
      </text>
    </svg>
  );
}

function timeAgo(d: Date, now: number): string {
  const s = Math.max(0, Math.round((now - d.getTime()) / 1000));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m`;
}

export function ThreatMap() {
  const workspaceId = useWorkspaceId();
  const [query, setQuery] = useState("");
  const [win, setWin] = useState<(typeof WINDOWS)[number]["key"]>("24h");
  const [selected, setSelected] = useState<string | null>(null);
  const [live, setLive] = useState(true);
  const [hidden, setHidden] = useState<Set<Classification>>(new Set());
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const incidents = useMemo(() => {
    const end = Math.max(
      ...MOCK_INCIDENTS.map((i) => new Date(i.startedAt).getTime()),
    );
    const ms = WINDOWS.find((w) => w.key === win)?.ms ?? 0;
    const q = query.trim().toLowerCase();
    const siteName = new Map(MOCK_SITES.map((s) => [s.id, s.name]));
    return MOCK_INCIDENTS.filter((i) => {
      if (hidden.has(i.classification)) return false;
      if (end - new Date(i.startedAt).getTime() > ms) return false;
      if (!q) return true;
      return [
        i.title,
        i.origin.ip,
        i.origin.city,
        i.origin.country,
        i.classification,
        siteName.get(i.siteId) ?? "",
      ]
        .join(" ")
        .toLowerCase()
        .includes(q);
    }).sort((a, b) => b.score - a.score);
  }, [query, win, hidden]);

  const { feed, pulses } = useLiveFeed(incidents, live);
  const sel = incidents.find((i) => i.id === selected) ?? null;
  const selSite = sel ? MOCK_SITES.find((s) => s.id === sel.siteId) : null;

  const stats = useMemo(() => {
    const byClass = new Map<Classification, number>();
    const byCountry = new Map<string, number>();
    const bySite = new Map<string, number>();
    let events = 0;
    for (const i of incidents) {
      byClass.set(i.classification, (byClass.get(i.classification) ?? 0) + 1);
      byCountry.set(
        i.origin.country,
        (byCountry.get(i.origin.country) ?? 0) + i.eventCount,
      );
      bySite.set(i.siteId, (bySite.get(i.siteId) ?? 0) + i.eventCount);
      events += i.eventCount;
    }
    const topCountries = [...byCountry.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);
    const topSites = MOCK_SITES.map((s) => ({
      site: s,
      n: bySite.get(s.id) ?? 0,
    }))
      .sort((a, b) => b.n - a.n)
      .slice(0, 4);
    return {
      byClass,
      topCountries,
      topSites,
      events,
      critical: incidents.filter((i) => i.severity === "critical").length,
      countries: byCountry.size,
    };
  }, [incidents]);

  const liveEvents =
    stats.events + feed.filter((f) => f.key.startsWith("live")).length;
  const maxCountry = stats.topCountries[0]?.[1] ?? 1;
  const maxSite = stats.topSites[0]?.n ?? 1;

  function toggleClass(c: Classification) {
    setHidden((h) => {
      const next = new Set(h);
      if (next.has(c)) next.delete(c);
      else next.add(c);
      return next;
    });
  }

  return (
    <div className="relative size-full overflow-hidden bg-[#05070b]">
      {/* Backdrop: vignette, faint grid and stars */}
      <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_50%_45%,#101b3a_0%,#070a12_45%,#04060a_80%)]" />
      <div className="pointer-events-none absolute inset-0 opacity-[0.25] [background-image:radial-gradient(#ffffff40_0.6px,transparent_0.6px)] [background-size:28px_28px]" />

      <ThreatGlobe
        incidents={incidents}
        sites={MOCK_SITES}
        selectedId={selected}
        pulses={pulses}
        onSelect={(id) => setSelected(id)}
      />

      {/* Top bar */}
      <div className="pointer-events-none absolute inset-x-0 top-0 flex items-center gap-2 p-3">
        <div className="pointer-events-auto relative w-full max-w-sm">
          <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search IP, country, decoy, technique..."
            className="h-8 w-full rounded-md border border-white/[0.08] bg-[#0b0f17]/85 pr-3 pl-8 text-xs backdrop-blur-md outline-none placeholder:text-muted-foreground focus:border-primary/60"
          />
        </div>
        <div className="pointer-events-auto flex items-center rounded-md border border-white/[0.08] bg-[#0b0f17]/85 p-0.5 text-[11px] backdrop-blur-md">
          {WINDOWS.map((w) => (
            <button
              key={w.key}
              type="button"
              onClick={() => setWin(w.key)}
              className={cn(
                "rounded px-2 py-1 text-muted-foreground hover:text-foreground",
                win === w.key && "bg-white/10 text-foreground",
              )}
            >
              {w.key}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={() => setLive((p) => !p)}
          className={cn(
            "pointer-events-auto flex h-8 items-center gap-1.5 rounded-md border px-2.5 text-[11px] font-medium backdrop-blur-md",
            live
              ? "border-emerald-400/30 bg-emerald-400/10 text-emerald-300"
              : "border-white/[0.08] bg-[#0b0f17]/85 text-muted-foreground",
          )}
        >
          {live ? (
            <>
              <span className="relative flex size-2">
                <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                <span className="relative inline-flex size-2 rounded-full bg-emerald-400" />
              </span>
              LIVE
              <PauseIcon className="size-3" />
            </>
          ) : (
            <>
              PAUSED
              <PlayIcon className="size-3" />
            </>
          )}
        </button>
        <div className="pointer-events-auto ml-auto flex items-center gap-2">
          <div className="hidden items-center gap-1 rounded-md border border-white/[0.08] bg-[#0b0f17]/85 p-0.5 text-[11px] backdrop-blur-md lg:flex">
            {CLASSES.map((c) => (
              <button
                key={c.key}
                type="button"
                onClick={() => toggleClass(c.key)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded px-2 py-1 transition-opacity hover:bg-white/5",
                  hidden.has(c.key) && "opacity-35",
                )}
              >
                <span
                  className="size-2 rounded-full"
                  style={{
                    backgroundColor: CLS_HEX[c.key],
                    boxShadow: `0 0 6px ${CLS_HEX[c.key]}`,
                  }}
                />
                {c.label}
              </button>
            ))}
          </div>
          <DemoBadge />
        </div>
      </div>

      {/* Left column: KPIs + live feed */}
      <div className="pointer-events-none absolute top-14 bottom-[170px] left-3 flex w-72 flex-col gap-3">
        <Panel
          title="Global activity"
          icon={<GlobeIcon className="size-3.5 text-sky-300" />}
        >
          <div className="grid grid-cols-2 gap-2 p-2.5">
            <Stat
              label="Incidents"
              value={incidents.length}
              hint={`${stats.critical} critical`}
            />
            <Stat
              label="Events"
              value={liveEvents.toLocaleString()}
              hint="in window"
            />
            <Stat
              label="AI agents"
              value={stats.byClass.get("ai_agent") ?? 0}
              color={CLS_HEX.ai_agent}
              hint="autonomous sessions"
            />
            <Stat label="Origins" value={stats.countries} hint="countries" />
          </div>
        </Panel>
        <Panel
          title="Live attack feed"
          icon={<RadioIcon className="size-3.5 text-emerald-300" />}
          className="flex min-h-0 flex-1 flex-col"
          right={
            <span className="font-mono text-[10px] text-muted-foreground">
              {feed.length}
            </span>
          }
        >
          <ul className="min-h-0 flex-1 overflow-y-auto p-1.5 [scrollbar-width:thin]">
            {feed.map((f, idx) => (
              <li key={f.key}>
                <button
                  type="button"
                  onClick={() => setSelected(f.incident.id)}
                  className={cn(
                    "group flex w-full gap-2 rounded-md px-2 py-1.5 text-left hover:bg-white/[0.04]",
                    idx === 0 &&
                      f.key.startsWith("live") &&
                      "animate-in fade-in slide-in-from-top-1 bg-white/[0.03]",
                  )}
                >
                  <span
                    className="mt-1 size-1.5 shrink-0 rounded-full"
                    style={{
                      backgroundColor: CLS_HEX[f.incident.classification],
                      boxShadow: `0 0 6px ${CLS_HEX[f.incident.classification]}`,
                    }}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1 font-mono text-[10.5px]">
                      <span className="text-foreground">
                        {f.incident.origin.ip}
                      </span>
                      <ArrowRightIcon className="size-2.5 text-muted-foreground" />
                      <span className="truncate text-sky-300/90">
                        {
                          MOCK_SITES.find((s) => s.id === f.incident.siteId)
                            ?.region
                        }
                      </span>
                    </span>
                    <span className="block truncate text-[11px] text-muted-foreground group-hover:text-foreground/80">
                      {f.action}
                    </span>
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground/70">
                    {timeAgo(f.at, now)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {/* Right column: selected incident or composition */}
      <div className="pointer-events-none absolute top-14 right-3 bottom-[170px] flex w-80 flex-col gap-3">
        {sel ? (
          <Panel
            title="Selected incident"
            icon={
              <CrosshairIcon
                className="size-3.5"
                style={{ color: SEV_HEX[sel.severity] }}
              />
            }
            right={
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="text-muted-foreground hover:text-foreground"
                aria-label="Clear selection"
              >
                <XIcon className="size-3.5" />
              </button>
            }
            className="animate-in fade-in slide-in-from-right-2"
          >
            <div className="space-y-3 p-3">
              <div className="flex items-start gap-3">
                <ScoreRing value={sel.score} color={SEV_HEX[sel.severity]} />
                <div className="min-w-0">
                  <p className="text-[13px] leading-snug font-medium">
                    {sel.title}
                  </p>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    <span
                      className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                      style={{
                        color: SEV_HEX[sel.severity],
                        backgroundColor: hexAlpha(SEV_HEX[sel.severity], 0.12),
                      }}
                    >
                      {sel.severity}
                    </span>
                    <span
                      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px]"
                      style={{
                        color: CLS_HEX[sel.classification],
                        backgroundColor: hexAlpha(
                          CLS_HEX[sel.classification],
                          0.12,
                        ),
                      }}
                    >
                      {sel.classification === "ai_agent" ? (
                        <SparklesIcon className="size-2.5" />
                      ) : null}
                      {CLS_LABEL[sel.classification]}
                    </span>
                  </div>
                </div>
              </div>
              <div className="grid grid-cols-[1fr_auto_1fr] items-center gap-2 rounded-md border border-white/[0.06] bg-white/[0.02] p-2 font-mono text-[10.5px]">
                <div className="min-w-0">
                  <div className="text-[9px] tracking-wide text-muted-foreground uppercase">
                    Origin
                  </div>
                  <div className="truncate">{sel.origin.ip}</div>
                  <div className="truncate text-muted-foreground">
                    {sel.origin.city},{" "}
                    {FLAG[sel.origin.country] ?? sel.origin.country}
                  </div>
                </div>
                <ArrowRightIcon
                  className="size-3.5"
                  style={{ color: CLS_HEX[sel.classification] }}
                />
                <div className="min-w-0 text-right">
                  <div className="text-[9px] tracking-wide text-muted-foreground uppercase">
                    Decoy
                  </div>
                  <div className="truncate text-sky-300">{selSite?.region}</div>
                  <div className="truncate text-muted-foreground">
                    {selSite?.kind}
                  </div>
                </div>
              </div>
              <div className="space-y-1.5">
                {(
                  [
                    ["Malicious", sel.scores.malicious],
                    ["Automation", sel.scores.automation],
                    ["AI agent", sel.scores.ai_agent],
                    ["Credential exposure", sel.scores.credential_exposure],
                    ["Lateral movement", sel.scores.lateral_movement],
                  ] as const
                ).map(([label, v]) => (
                  <div
                    key={label}
                    className="grid grid-cols-[110px_1fr_28px] items-center gap-2 text-[11px]"
                  >
                    <span className="text-muted-foreground">{label}</span>
                    <span className="h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
                      <span
                        className="block h-full rounded-full"
                        style={{
                          width: `${v ?? 0}%`,
                          background: `linear-gradient(90deg, ${hexAlpha(SEV_HEX[sel.severity], 0.5)}, ${SEV_HEX[sel.severity]})`,
                        }}
                      />
                    </span>
                    <span className="text-right font-mono tabular-nums">
                      {v ?? 0}
                    </span>
                  </div>
                ))}
              </div>
              <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                <span>
                  {sel.eventCount} events &middot; {sel.decoyCount} decoys
                </span>
                <Link
                  href={`/workspaces/${workspaceId}/incidents/demo`}
                  className="inline-flex items-center gap-1 rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground hover:bg-primary/90"
                >
                  Investigate
                  <ArrowRightIcon className="size-3" />
                </Link>
              </div>
            </div>
          </Panel>
        ) : (
          <Panel
            title="Threat composition"
            icon={<ShieldAlertIcon className="size-3.5 text-rose-300" />}
          >
            <div className="space-y-3 p-3">
              <div className="flex h-2 overflow-hidden rounded-full bg-white/[0.06]">
                {CLASSES.map((c) => {
                  const n = stats.byClass.get(c.key) ?? 0;
                  return n ? (
                    <span
                      key={c.key}
                      style={{
                        width: `${(n / Math.max(incidents.length, 1)) * 100}%`,
                        backgroundColor: CLS_HEX[c.key],
                      }}
                    />
                  ) : null;
                })}
              </div>
              <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                {CLASSES.map((c) => (
                  <div key={c.key} className="flex items-center gap-1.5">
                    <span
                      className="size-2 rounded-sm"
                      style={{ backgroundColor: CLS_HEX[c.key] }}
                    />
                    <span className="text-muted-foreground">{c.label}</span>
                    <span className="ml-auto font-mono">
                      {stats.byClass.get(c.key) ?? 0}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </Panel>
        )}
        <Panel
          title="Top origins"
          icon={<GlobeIcon className="size-3.5 text-muted-foreground" />}
        >
          <ul className="space-y-1.5 p-3">
            {stats.topCountries.map(([cc, n]) => (
              <li
                key={cc}
                className="grid grid-cols-[24px_1fr_44px] items-center gap-2 text-[11px]"
              >
                <span className="rounded bg-white/[0.06] px-1 text-center font-mono text-[10px]">
                  {cc}
                </span>
                <span className="relative h-5 overflow-hidden rounded bg-white/[0.03]">
                  <span
                    className="absolute inset-y-0 left-0 rounded bg-gradient-to-r from-rose-500/10 to-rose-500/40"
                    style={{ width: `${(n / maxCountry) * 100}%` }}
                  />
                  <span className="relative px-1.5 leading-5 text-foreground/90">
                    {FLAG[cc] ?? cc}
                  </span>
                </span>
                <span className="text-right font-mono tabular-nums text-muted-foreground">
                  {n}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel
          title="Targeted decoy sites"
          icon={<CrosshairIcon className="size-3.5 text-sky-300" />}
          className="min-h-0"
        >
          <ul className="space-y-1.5 p-3">
            {stats.topSites.map(({ site, n }) => (
              <li key={site.id} className="text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="truncate font-mono text-sky-200/90">
                    {site.name}
                  </span>
                  <span className="font-mono text-muted-foreground tabular-nums">
                    {n}
                  </span>
                </div>
                <div className="mt-1 h-1 overflow-hidden rounded-full bg-white/[0.05]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-sky-500/40 to-sky-300"
                    style={{ width: `${(n / maxSite) * 100}%` }}
                  />
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {/* Bottom incident strip */}
      <div className="absolute inset-x-0 bottom-0 flex items-stretch gap-3 bg-gradient-to-t from-[#04060a] via-[#04060a]/95 to-transparent px-3 pt-8 pb-3">
        <div className="flex w-28 shrink-0 flex-col justify-center rounded-lg border border-white/[0.07] bg-[#0b0f17]/85 px-3 backdrop-blur-md">
          <span className="font-mono text-3xl leading-none font-semibold">
            {incidents.length}
          </span>
          <span className="section-label mt-1.5">Total incidents</span>
        </div>
        <div className="flex min-w-0 flex-1 gap-2 overflow-x-auto pb-1 [scrollbar-width:thin]">
          {incidents.length === 0 ? (
            <p className="self-center px-2 text-xs text-muted-foreground">
              No incidents match this search, class filter and time window.
            </p>
          ) : null}
          {incidents.map((i) => {
            const isSel = selected === i.id;
            const sev = SEV_HEX[i.severity];
            return (
              <button
                key={i.id}
                type="button"
                onClick={() => setSelected(isSel ? null : i.id)}
                className={cn(
                  "group relative w-64 shrink-0 overflow-hidden rounded-lg border border-white/[0.07] bg-[#0b0f17]/85 p-2.5 text-left backdrop-blur-md transition-all hover:-translate-y-0.5 hover:border-white/15",
                  isSel && "-translate-y-0.5 border-white/25",
                )}
                style={{
                  borderLeft: `3px solid ${sev}`,
                  boxShadow: isSel
                    ? `0 0 0 1px ${hexAlpha(sev, 0.4)}, 0 8px 28px ${hexAlpha(sev, 0.25)}`
                    : undefined,
                }}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span
                    className="font-mono font-semibold"
                    style={{ color: sev }}
                  >
                    {i.score}%
                  </span>
                  <span className="flex items-center gap-1.5 font-mono text-[10px] text-muted-foreground">
                    {i.origin.country}
                    <ArrowRightIcon className="size-2.5" />
                    {MOCK_SITES.find((s) => s.id === i.siteId)?.region}
                  </span>
                </div>
                <div className="mt-1 line-clamp-2 h-8 text-xs leading-4 font-medium">
                  {i.title}
                </div>
                <div className="mt-1.5 flex items-center gap-1.5">
                  <span
                    className="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
                    style={{ color: sev, backgroundColor: hexAlpha(sev, 0.12) }}
                  >
                    {i.severity === "critical" || i.severity === "high"
                      ? "Critical"
                      : "Suspicious"}
                  </span>
                  <span
                    className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px]"
                    style={{
                      color: CLS_HEX[i.classification],
                      backgroundColor: hexAlpha(CLS_HEX[i.classification], 0.1),
                    }}
                  >
                    {CLS_LABEL[i.classification]}
                  </span>
                </div>
                <div className="mt-1.5 flex gap-3 text-[10px] text-muted-foreground">
                  <span>{i.eventCount} events</span>
                  <span>{i.decoyCount} decoys involved</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
