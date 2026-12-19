// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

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
import type {
  Classification,
  IncidentRead,
  Severity,
  ThreatMapRead,
  ThreatOrigin,
  ThreatSession,
} from "@/client/types.gen";
import { ErrorState } from "@/components/common/error-state";
import { useIncidents } from "@/hooks/use-incidents";
import { useThreatMap } from "@/hooks/use-threat-map";
import { useWorkspaceId } from "@/hooks/use-workspace-id";
import { cn } from "@/lib/utils";
import { dominantClass, originKey, originName } from "./origins";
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
  { key: "1h", ms: 3600_000, label: "hour" },
  { key: "24h", ms: 86400_000, label: "24 hours" },
  { key: "7d", ms: 7 * 86400_000, label: "7 days" },
  { key: "30d", ms: 30 * 86400_000, label: "30 days" },
] as const;

type WindowKey = (typeof WINDOWS)[number]["key"];

const CLASSES: { key: Classification; label: string }[] = [
  { key: "ai_agent", label: "AI agent" },
  { key: "script", label: "Script" },
  { key: "human", label: "Human" },
  { key: "unknown", label: "Unknown" },
  { key: "background_noise", label: "Noise" },
];

const CLS_LABEL: Record<Classification, string> = {
  ai_agent: "AI agent",
  script: "Script",
  human: "Human",
  unknown: "Unknown",
  background_noise: "Background noise",
};

const SEV_RANK: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

type Selection =
  | { kind: "origin"; key: string }
  | { kind: "incident"; id: string }
  | null;

function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

function matches(q: string, values: (string | null | undefined)[]): boolean {
  if (!q) return true;
  return values.join(" ").toLowerCase().includes(q);
}

function originMatches(o: ThreatOrigin, q: string): boolean {
  return matches(q, [
    o.country,
    o.country_name,
    ...o.src_ips,
    ...o.decoys.map((d) => d.name),
    ...o.techniques.map((t) => t.technique_id),
  ]);
}

/** Ring pulses at the origin of every session that showed up since the previous poll. */
function usePulses(data: ThreatMapRead | undefined): GlobePulse[] {
  const [pulses, setPulses] = useState<GlobePulse[]>([]);
  const prev = useRef<string | null>(null);
  useEffect(() => {
    if (!data) return;
    const since = prev.current;
    prev.current = data.generated_at;
    if (since === null) return;
    const fresh: GlobePulse[] = data.recent
      .filter(
        (r): r is ThreatSession & { lat: number; lng: number } =>
          r.last_seen_at > since && r.lat !== null && r.lng !== null,
      )
      .map((r) => ({
        key: `${r.session_id}-${r.last_seen_at}`,
        lat: r.lat,
        lng: r.lng,
        color: CLS_HEX[r.classification],
      }));
    if (fresh.length === 0) return;
    setPulses((p) => [...p, ...fresh]);
    const t = setTimeout(() => {
      setPulses((p) => p.filter((x) => !fresh.includes(x)));
    }, 2600);
    return () => clearTimeout(t);
  }, [data]);
  return pulses;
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

function Chip({
  color,
  children,
}: {
  color: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
      style={{ color, backgroundColor: hexAlpha(color, 0.12) }}
    >
      {children}
    </span>
  );
}

function ClassBar({
  counts,
}: {
  counts: { [key in Classification]?: number };
}) {
  const total = CLASSES.reduce((n, c) => n + (counts[c.key] ?? 0), 0);
  return (
    <div className="flex h-2 overflow-hidden rounded-full bg-white/[0.06]">
      {CLASSES.map((c) => {
        const n = counts[c.key] ?? 0;
        return n ? (
          <span
            key={c.key}
            title={`${c.label}: ${n}`}
            style={{
              width: `${(n / Math.max(total, 1)) * 100}%`,
              backgroundColor: CLS_HEX[c.key],
            }}
          />
        ) : null;
      })}
    </div>
  );
}

function timeAgo(iso: string, now: number): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

function OriginPanel({
  origin,
  workspaceId,
  onClose,
}: {
  origin: ThreatOrigin;
  workspaceId: string;
  onClose: () => void;
}) {
  const top = SEVERITIES.find((s) => (origin.by_severity[s] ?? 0) > 0);
  const color = top ? SEV_HEX[top] : CLS_HEX[dominantClass(origin)];
  return (
    <Panel
      title="Selected origin"
      icon={<CrosshairIcon className="size-3.5" style={{ color }} />}
      right={
        <button
          type="button"
          onClick={onClose}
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
          <ScoreRing value={origin.max_score} color={color} />
          <div className="min-w-0">
            <p className="text-[13px] leading-snug font-medium">
              {originName(origin)}
            </p>
            <p className="mt-0.5 font-mono text-[10.5px] text-muted-foreground">
              {origin.events} events &middot; {origin.sessions} sessions
              &middot; {origin.src_ip_count} addresses
            </p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {origin.live_sessions ? (
                <Chip color="#34d399">{origin.live_sessions} live</Chip>
              ) : null}
              {SEVERITIES.filter((s) => origin.by_severity[s]).map((s) => (
                <Chip key={s} color={SEV_HEX[s]}>
                  {origin.by_severity[s]} {s}
                </Chip>
              ))}
            </div>
          </div>
        </div>
        <ClassBar counts={origin.by_classification} />
        <div>
          <div className="section-label mb-1">Addresses</div>
          <ul className="space-y-0.5 font-mono text-[10.5px]">
            {origin.src_ips.slice(0, 5).map((ip) => (
              <li key={ip} className="truncate">
                {ip}
              </li>
            ))}
          </ul>
        </div>
        {origin.techniques.length ? (
          <div className="flex flex-wrap gap-1">
            {origin.techniques.map((t) => (
              <span
                key={t.technique_id}
                title={t.name ?? undefined}
                className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary"
              >
                {t.technique_id}
              </span>
            ))}
          </div>
        ) : null}
        {origin.decoys.length ? (
          <ul className="space-y-1 text-[11px]">
            {origin.decoys.map((d) => (
              <li key={d.decoy_id} className="flex justify-between gap-2">
                <Link
                  href={`/workspaces/${workspaceId}/decoys/${d.decoy_id}`}
                  className="truncate font-mono text-sky-200/90 hover:underline"
                >
                  {d.name}
                </Link>
                <span className="font-mono text-muted-foreground tabular-nums">
                  {d.events}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
      </div>
    </Panel>
  );
}

function IncidentPanel({
  incident,
  origins,
  workspaceId,
  onClose,
}: {
  incident: IncidentRead;
  origins: ThreatOrigin[];
  workspaceId: string;
  onClose: () => void;
}) {
  const sev = SEV_HEX[incident.severity];
  return (
    <Panel
      title="Selected incident"
      icon={<CrosshairIcon className="size-3.5" style={{ color: sev }} />}
      right={
        <button
          type="button"
          onClick={onClose}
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
          <ScoreRing value={incident.score} color={sev} />
          <div className="min-w-0">
            <p className="font-mono text-[10px] text-muted-foreground">
              {incident.label}
            </p>
            <p className="text-[13px] leading-snug font-medium">
              {incident.title}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              <Chip color={sev}>{incident.severity}</Chip>
              <Chip color={CLS_HEX[incident.classification]}>
                {incident.classification === "ai_agent" ? (
                  <SparklesIcon className="size-2.5" />
                ) : null}
                {CLS_LABEL[incident.classification]}
              </Chip>
              {incident.status === "active" ? (
                <Chip color="#34d399">active</Chip>
              ) : null}
            </div>
          </div>
        </div>
        <div className="rounded-md border border-white/[0.06] bg-white/[0.02] p-2 font-mono text-[10.5px]">
          <div className="text-[9px] tracking-wide text-muted-foreground uppercase">
            Origins
          </div>
          <div className="truncate">
            {origins.length
              ? origins.map(originName).join(", ")
              : "Not in this window"}
          </div>
          <div className="truncate text-muted-foreground">
            {incident.src_ips.slice(0, 3).join(", ")}
            {incident.src_ips.length > 3
              ? ` +${incident.src_ips.length - 3}`
              : ""}
          </div>
        </div>
        <div className="flex flex-wrap gap-1">
          {incident.techniques.slice(0, 6).map((t) => (
            <span
              key={t}
              className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary"
            >
              {t}
            </span>
          ))}
        </div>
        <div className="flex items-center justify-between text-[11px] text-muted-foreground">
          <span>
            {plural(incident.session_count, "session")} &middot;{" "}
            {plural(incident.alert_count, "alert")}
          </span>
          <Link
            href={`/workspaces/${workspaceId}/incidents/${incident.id}`}
            className="inline-flex items-center gap-1 rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground hover:bg-primary/90"
          >
            Investigate
            <ArrowRightIcon className="size-3" />
          </Link>
        </div>
      </div>
    </Panel>
  );
}

export function ThreatMap() {
  const workspaceId = useWorkspaceId();
  const [query, setQuery] = useState("");
  const [win, setWin] = useState<WindowKey>("24h");
  const [live, setLive] = useState(true);
  const [hidden, setHidden] = useState<Set<Classification>>(new Set());
  const [selection, setSelection] = useState<Selection>(null);
  const [now, setNow] = useState(() => Date.now());

  const windowDef = WINDOWS.find((w) => w.key === win) ?? WINDOWS[1];
  const map = useThreatMap(workspaceId, windowDef.ms, live);
  const incidentsQ = useIncidents(workspaceId, windowDef.ms);
  const data = map.data;
  const pulses = usePulses(data);

  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const q = query.trim().toLowerCase();

  const origins = useMemo(
    () =>
      (data?.origins ?? []).filter(
        (o) => !hidden.has(dominantClass(o)) && originMatches(o, q),
      ),
    [data, hidden, q],
  );

  const incidents = useMemo(
    () =>
      incidentsQ.items
        .filter(
          (i) =>
            !hidden.has(i.classification) &&
            matches(q, [i.label, i.title, ...i.src_ips, ...i.techniques]),
        )
        .sort(
          (a, b) =>
            SEV_RANK[b.severity] - SEV_RANK[a.severity] || b.score - a.score,
        ),
    [incidentsQ.items, hidden, q],
  );

  const feed = useMemo(
    () =>
      (data?.recent ?? []).filter(
        (r) =>
          !hidden.has(r.classification) &&
          matches(q, [r.src_ip, r.country, r.decoy_name]),
      ),
    [data, hidden, q],
  );

  const selOrigin =
    selection?.kind === "origin"
      ? (origins.find((o) => originKey(o) === selection.key) ?? null)
      : null;
  const selIncident =
    selection?.kind === "incident"
      ? (incidents.find((i) => i.id === selection.id) ?? null)
      : null;

  // Origins sharing an address with the selected incident (origin address lists are
  // truncated, so this is best effort).
  const incidentOrigins = useMemo(() => {
    if (!selIncident) return [];
    const ips = new Set(selIncident.src_ips);
    return (data?.origins ?? []).filter((o) =>
      o.src_ips.some((ip) => ips.has(ip)),
    );
  }, [selIncident, data]);
  const highlighted = useMemo(
    () => new Set(incidentOrigins.map(originKey)),
    [incidentOrigins],
  );

  const totals = data?.totals;
  const topOrigins = origins.slice(0, 5);
  const maxOrigin = topOrigins[0]?.events ?? 1;
  const topDecoys = (data?.decoys ?? []).slice(0, 4);
  const maxDecoy = topDecoys[0]?.events ?? 1;
  const empty =
    !!data && data.totals.events === 0 && incidentsQ.items.length === 0;
  let stripMessage = "No incidents match this search and class filter.";
  if (incidentsQ.isLoading) stripMessage = "Loading incidents...";
  else if (incidentsQ.items.length === 0)
    stripMessage = `No incidents in the last ${windowDef.label}.`;
  const critical = incidents.filter(
    (i) => i.severity === "critical" || i.severity === "high",
  ).length;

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
        origins={origins}
        selectedKey={selOrigin ? originKey(selOrigin) : null}
        highlighted={highlighted}
        pulses={pulses}
        onSelect={(key) => setSelection(key ? { kind: "origin", key } : null)}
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
          title={live ? "Refreshing every 10 seconds" : "Auto refresh paused"}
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
        <div className="pointer-events-auto ml-auto hidden items-center gap-1 rounded-md border border-white/[0.08] bg-[#0b0f17]/85 p-0.5 text-[11px] backdrop-blur-md lg:flex">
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
      </div>

      {map.isError ? (
        <div className="absolute inset-x-0 top-20 z-10 mx-auto w-full max-w-md">
          <ErrorState error={map.error} onRetry={() => map.refetch()} />
        </div>
      ) : null}
      {empty ? (
        <div className="pointer-events-none absolute inset-0 z-10 grid place-items-center">
          <div className="pointer-events-auto max-w-sm rounded-lg border border-white/[0.08] bg-[#0b0f17]/90 px-6 py-5 text-center backdrop-blur-md">
            <GlobeIcon className="mx-auto size-7 text-muted-foreground" />
            <p className="mt-2 text-sm font-medium">
              No attack activity in the last {windowDef.label}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">
              Origins appear here as sensors report events on your decoys. Widen
              the time window or plant more decoys.
            </p>
            <Link
              href={`/workspaces/${workspaceId}/decoys`}
              className="mt-3 inline-flex rounded-md bg-primary px-2.5 py-1 text-[11px] font-medium text-primary-foreground hover:bg-primary/90"
            >
              Manage decoys
            </Link>
          </div>
        </div>
      ) : null}

      {/* Left column: KPIs + live feed */}
      <div className="pointer-events-none absolute top-14 bottom-[170px] left-3 flex w-72 flex-col gap-3">
        <Panel
          title="Global activity"
          icon={<GlobeIcon className="size-3.5 text-sky-300" />}
        >
          <div className="grid grid-cols-2 gap-2 p-2.5">
            <Stat
              label="Sessions"
              value={totals?.sessions ?? 0}
              hint={`${totals?.live_sessions ?? 0} live`}
            />
            <Stat
              label="Events"
              value={(totals?.events ?? 0).toLocaleString()}
              hint="in window"
            />
            <Stat
              label="AI agents"
              value={data?.by_classification.ai_agent ?? 0}
              color={CLS_HEX.ai_agent}
              hint="autonomous sessions"
            />
            <Stat
              label="Origins"
              value={totals?.countries ?? 0}
              hint={
                totals?.unknown_events
                  ? `countries, ${totals.unknown_events} events unknown`
                  : "countries"
              }
            />
          </div>
        </Panel>
        <Panel
          title="Recent sessions"
          icon={<RadioIcon className="size-3.5 text-emerald-300" />}
          className="flex min-h-0 flex-1 flex-col"
          right={
            <span className="font-mono text-[10px] text-muted-foreground">
              {feed.length}
            </span>
          }
        >
          <ul className="min-h-0 flex-1 overflow-y-auto p-1.5 [scrollbar-width:thin]">
            {feed.length === 0 ? (
              <li className="px-2 py-4 text-center text-[11px] text-muted-foreground">
                No sessions in this window.
              </li>
            ) : null}
            {feed.map((r) => (
              <li key={r.session_id}>
                <button
                  type="button"
                  onClick={() =>
                    setSelection({
                      kind: "origin",
                      key: originKey(r),
                    })
                  }
                  className="group flex w-full gap-2 rounded-md px-2 py-1.5 text-left hover:bg-white/[0.04]"
                >
                  <span
                    className="mt-1 size-1.5 shrink-0 rounded-full"
                    style={{
                      backgroundColor: CLS_HEX[r.classification],
                      boxShadow: `0 0 6px ${CLS_HEX[r.classification]}`,
                    }}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-1 font-mono text-[10.5px]">
                      <span className="text-foreground">{r.src_ip}</span>
                      <ArrowRightIcon className="size-2.5 shrink-0 text-muted-foreground" />
                      <span className="truncate text-sky-300/90">
                        {r.decoy_name ?? "decoy"}
                      </span>
                    </span>
                    <span className="block truncate text-[11px] text-muted-foreground group-hover:text-foreground/80">
                      {r.country ?? "unknown"} &middot;{" "}
                      {CLS_LABEL[r.classification]} &middot; {r.events} events
                      {r.severity ? ` · ${r.severity}` : ""}
                      {r.live ? " · live" : ""}
                    </span>
                  </span>
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground/70">
                    {timeAgo(r.last_seen_at, now)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {/* Right column: selection or composition, origins, decoys */}
      <div className="pointer-events-none absolute top-14 right-3 bottom-[170px] flex w-80 flex-col gap-3 overflow-y-auto [scrollbar-width:none]">
        {selOrigin ? (
          <OriginPanel
            origin={selOrigin}
            workspaceId={workspaceId}
            onClose={() => setSelection(null)}
          />
        ) : null}
        {selIncident ? (
          <IncidentPanel
            incident={selIncident}
            origins={incidentOrigins}
            workspaceId={workspaceId}
            onClose={() => setSelection(null)}
          />
        ) : null}
        {!selOrigin && !selIncident ? (
          <Panel
            title="Threat composition"
            icon={<ShieldAlertIcon className="size-3.5 text-rose-300" />}
          >
            <div className="space-y-3 p-3">
              <ClassBar counts={data?.by_classification ?? {}} />
              <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-[11px]">
                {CLASSES.map((c) => (
                  <div key={c.key} className="flex items-center gap-1.5">
                    <span
                      className="size-2 rounded-sm"
                      style={{ backgroundColor: CLS_HEX[c.key] }}
                    />
                    <span className="text-muted-foreground">{c.label}</span>
                    <span className="ml-auto font-mono">
                      {data?.by_classification[c.key] ?? 0}
                    </span>
                  </div>
                ))}
              </div>
              {data?.techniques.length ? (
                <div className="flex flex-wrap gap-1">
                  {data.techniques.slice(0, 6).map((t) => (
                    <span
                      key={t.technique_id}
                      title={t.name ?? undefined}
                      className="rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] text-primary"
                    >
                      {t.technique_id} {t.sessions}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>
          </Panel>
        ) : null}
        <Panel
          title="Top origins"
          icon={<GlobeIcon className="size-3.5 text-muted-foreground" />}
        >
          <ul className="space-y-1.5 p-3">
            {topOrigins.length === 0 ? (
              <li className="text-[11px] text-muted-foreground">
                No origins in this window.
              </li>
            ) : null}
            {topOrigins.map((o) => (
              <li key={originKey(o)}>
                <button
                  type="button"
                  onClick={() =>
                    setSelection({ kind: "origin", key: originKey(o) })
                  }
                  className="grid w-full grid-cols-[24px_1fr_44px] items-center gap-2 text-left text-[11px]"
                >
                  <span className="rounded bg-white/[0.06] px-1 text-center font-mono text-[10px]">
                    {o.country ?? "??"}
                  </span>
                  <span className="relative h-5 overflow-hidden rounded bg-white/[0.03]">
                    <span
                      className="absolute inset-y-0 left-0 rounded bg-gradient-to-r from-rose-500/10 to-rose-500/40"
                      style={{ width: `${(o.events / maxOrigin) * 100}%` }}
                    />
                    <span className="relative px-1.5 leading-5 text-foreground/90">
                      {originName(o)}
                    </span>
                  </span>
                  <span className="text-right font-mono tabular-nums text-muted-foreground">
                    {o.events}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </Panel>
        <Panel
          title="Targeted decoys"
          icon={<CrosshairIcon className="size-3.5 text-sky-300" />}
          className="min-h-0"
        >
          <ul className="space-y-1.5 p-3">
            {topDecoys.length === 0 ? (
              <li className="text-[11px] text-muted-foreground">
                No decoy was hit in this window.
              </li>
            ) : null}
            {topDecoys.map((d) => (
              <li key={d.decoy_id} className="text-[11px]">
                <div className="flex items-center justify-between gap-2">
                  <Link
                    href={`/workspaces/${workspaceId}/decoys/${d.decoy_id}`}
                    className="truncate font-mono text-sky-200/90 hover:underline"
                  >
                    {d.name}
                  </Link>
                  <span className="font-mono text-muted-foreground tabular-nums">
                    {d.events}
                  </span>
                </div>
                <div className="mt-1 h-1 overflow-hidden rounded-full bg-white/[0.05]">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-sky-500/40 to-sky-300"
                    style={{ width: `${(d.events / maxDecoy) * 100}%` }}
                  />
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      </div>

      {/* Bottom incident strip */}
      <div className="absolute inset-x-0 bottom-0 flex items-stretch gap-3 bg-gradient-to-t from-[#04060a] via-[#04060a]/95 to-transparent px-3 pt-8 pb-3">
        <Link
          href={`/workspaces/${workspaceId}/incidents`}
          className="flex w-28 shrink-0 flex-col justify-center rounded-lg border border-white/[0.07] bg-[#0b0f17]/85 px-3 backdrop-blur-md hover:border-white/15"
        >
          <span className="font-mono text-3xl leading-none font-semibold">
            {incidents.length}
          </span>
          <span className="section-label mt-1.5">Incidents</span>
          <span className="mt-0.5 text-[10px] text-muted-foreground">
            {critical} high or critical
          </span>
        </Link>
        <div className="flex min-w-0 flex-1 gap-2 overflow-x-auto pb-1 [scrollbar-width:thin]">
          {incidents.length === 0 ? (
            <p className="self-center px-2 text-xs text-muted-foreground">
              {stripMessage}
            </p>
          ) : null}
          {incidents.map((i) => {
            const isSel = selIncident?.id === i.id;
            const sev = SEV_HEX[i.severity];
            return (
              <button
                key={i.id}
                type="button"
                onClick={() =>
                  setSelection(isSel ? null : { kind: "incident", id: i.id })
                }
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
                    {i.score}
                  </span>
                  <span className="font-mono text-[10px] text-muted-foreground">
                    {i.label}
                  </span>
                </div>
                <div className="mt-1 line-clamp-2 h-8 text-xs leading-4 font-medium">
                  {i.title}
                </div>
                <div className="mt-1.5 flex items-center gap-1.5">
                  <Chip color={sev}>{i.severity}</Chip>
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
                  <span>{plural(i.session_count, "session")}</span>
                  <span>{plural(i.event_count, "event")}</span>
                  <span>{plural(i.decoy_count, "decoy")}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
