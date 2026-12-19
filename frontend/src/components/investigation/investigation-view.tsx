// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { format } from "date-fns";
import {
  BotIcon,
  ChevronRightIcon,
  FlaskConicalIcon,
  WaypointsIcon,
} from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import type { Severity } from "@/client/types.gen";
import { JsonViewer } from "@/components/common/json-viewer";
import { RadialGraph } from "@/components/graph/radial-graph";
import type {
  InvestigationData,
  KeyValue,
} from "@/components/investigation/types";
import { ScoreBar } from "@/components/scores/score-bar";
import { ClassificationBadge } from "@/components/sessions/classification-badge";
import { ExplanationTab } from "@/components/sessions/explanation-tab";
import { IntentBadge } from "@/components/sessions/intent-badge";
import { PredictionTab } from "@/components/sessions/prediction-tab";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cn } from "@/lib/utils";

const SEV_VAR: Record<Severity, string> = {
  low: "var(--sev-low)",
  medium: "var(--sev-medium)",
  high: "var(--sev-high)",
  critical: "var(--sev-critical)",
};

const SCORE_LABELS = [
  ["malicious", "Malicious"],
  ["automation", "Automation"],
  ["ai_agent", "AI agent"],
  ["credential_exposure", "Credential exposure"],
  ["lateral_movement", "Lateral movement"],
] as const;

type View = "both" | "details" | "graph";

function SectionLabel({ children }: { children: React.ReactNode }) {
  return <h3 className="section-label mb-1.5">{children}</h3>;
}

function KeyValueRows({ rows }: { rows: KeyValue[] }) {
  return (
    <dl className="divide-y divide-border/60 rounded-md border bg-card text-xs">
      {rows.map(([k, v]) => (
        <div key={k} className="flex gap-3 px-2.5 py-1.5">
          <dt className="w-28 shrink-0 text-muted-foreground">{k}</dt>
          <dd className="min-w-0 break-all font-mono">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

function EventCards({
  data,
  selected,
  onSelect,
}: {
  data: InvestigationData;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const [highRisk, setHighRisk] = useState(false);
  const items = data.timeline.filter(
    (t) => !highRisk || t.severity === "high" || t.severity === "critical",
  );
  const times = data.timeline.map((t) => new Date(t.at).getTime());
  const t0 = Math.min(...times);
  const span = Math.max(1, Math.max(...times) - t0);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="px-3 pb-2">
        <div className="relative h-5 rounded bg-muted/60">
          {data.timeline.map((t) => (
            <button
              key={t.id}
              type="button"
              aria-label={t.title}
              onClick={() => onSelect(t.id)}
              className="absolute top-0.5 h-4 w-1.5 -translate-x-1/2 rounded-sm"
              style={{
                left: `${((new Date(t.at).getTime() - t0) / span) * 96 + 2}%`,
                backgroundColor: SEV_VAR[t.severity],
                opacity: selected === t.id ? 1 : 0.55,
              }}
            />
          ))}
        </div>
      </div>
      <label
        htmlFor="high-risk"
        className="flex items-center gap-2 px-3 pb-2 text-xs text-muted-foreground"
      >
        <Switch
          id="high-risk"
          checked={highRisk}
          onCheckedChange={setHighRisk}
        />
        High risk attack paths
      </label>
      <div className="min-h-0 flex-1 space-y-2 overflow-auto px-3 pb-3">
        {data.timelineLoading ? (
          <>
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
          </>
        ) : null}
        {!data.timelineLoading && items.length === 0 ? (
          <p className="py-6 text-center text-xs text-muted-foreground">
            No events match this filter.
          </p>
        ) : null}
        {items.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => onSelect(t.id)}
            className={cn(
              "block w-full rounded-md border bg-card p-2.5 text-left transition-colors hover:bg-accent/60",
              selected === t.id && "border-primary/70 bg-accent",
            )}
          >
            <div className="font-mono text-[10px] text-muted-foreground">
              {format(new Date(t.at), "yyyy-MM-dd HH:mm:ss")}
            </div>
            <div className="mt-0.5 text-[13px] leading-snug font-medium">
              {t.title}
            </div>
            {t.detail ? (
              <div className="mt-0.5 line-clamp-2 text-[11px] text-muted-foreground">
                {t.detail}
              </div>
            ) : null}
            <div className="mt-2 h-1 rounded-full bg-muted">
              <div
                className="h-full rounded-full"
                style={{
                  width: `${Math.round(t.weight * 100)}%`,
                  backgroundColor: SEV_VAR[t.severity],
                }}
              />
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}

function LeftPane({
  data,
  selected,
  onSelect,
}: {
  data: InvestigationData;
  selected: string | null;
  onSelect: (id: string) => void;
}) {
  const assets = data.graph?.nodes.filter(
    (n) => n.kind === "decoy" || n.kind === "asset",
  );
  return (
    <Tabs defaultValue="event" className="flex min-h-0 flex-1 flex-col gap-0">
      <div className="px-3 pt-3 pb-2">
        <h2 className="text-[13px] leading-snug font-semibold">{data.title}</h2>
        <div className="mt-1 flex items-center gap-2 text-[11px] text-muted-foreground">
          <ClassificationBadge value={data.classification} showIcon />
          <IntentBadge value={data.intent} reasons={data.intentReasons} />
          <span>{data.status}</span>
        </div>
      </div>
      <TabsList variant="line" className="w-full justify-start px-3">
        <TabsTrigger value="event">Event</TabsTrigger>
        <TabsTrigger value="interaction">Interaction</TabsTrigger>
        <TabsTrigger value="asset">Asset</TabsTrigger>
        <TabsTrigger value="actions">Actions</TabsTrigger>
      </TabsList>
      <TabsContent value="event" className="mt-3 flex min-h-0 flex-1 flex-col">
        <EventCards data={data} selected={selected} onSelect={onSelect} />
      </TabsContent>
      <TabsContent
        value="interaction"
        className="mt-3 space-y-1.5 overflow-auto px-3 text-xs"
      >
        {(data.graph?.edges ?? []).map((e) => (
          <div key={e.id} className="rounded-md border bg-card p-2">
            <div className="font-mono text-[11px]">
              {e.source.split(":")[1]}{" "}
              <ChevronRightIcon className="inline size-3" />{" "}
              {e.target.split(":")[1]}
            </div>
            <div className="text-muted-foreground">
              {data.edgeLabels?.[e.id] ?? e.kind.replace(/_/g, " ")} x
              {e.weight ?? 1}
            </div>
          </div>
        ))}
      </TabsContent>
      <TabsContent
        value="asset"
        className="mt-3 space-y-1.5 overflow-auto px-3 text-xs"
      >
        {(assets ?? []).map((n) => (
          <div
            key={n.id}
            className="rounded-md border bg-card p-2 font-mono text-[11px]"
          >
            {n.label}
          </div>
        ))}
        {assets?.length === 0 ? (
          <p className="text-muted-foreground">No assets involved.</p>
        ) : null}
      </TabsContent>
      <TabsContent
        value="actions"
        className="mt-3 space-y-1.5 overflow-auto px-3 text-xs"
      >
        {(data.recommended ?? []).map((a) => (
          <div key={a} className="rounded-md border bg-card p-2">
            {a}
          </div>
        ))}
        {!data.recommended?.length ? (
          <p className="text-muted-foreground">No recommended actions yet.</p>
        ) : null}
      </TabsContent>
    </Tabs>
  );
}

function CenterPane({
  data,
  selected,
}: {
  data: InvestigationData;
  selected: string | null;
}) {
  const sel = data.timeline.find((t) => t.id === selected);
  return (
    <Tabs defaultValue="detect" className="flex min-h-0 flex-1 flex-col gap-0">
      <TabsList variant="line" className="w-full justify-start px-3 pt-2">
        <TabsTrigger value="detect">Detect</TabsTrigger>
        <TabsTrigger value="scores">Scores</TabsTrigger>
        <TabsTrigger value="respond">Respond</TabsTrigger>
        <TabsTrigger value="forensics">Forensics</TabsTrigger>
      </TabsList>
      <div className="min-h-0 flex-1 overflow-auto p-3">
        <TabsContent value="detect" className="space-y-5">
          {sel ? (
            <section>
              <SectionLabel>Selected event</SectionLabel>
              <div
                className="rounded-md border bg-card p-2.5 text-xs"
                style={{ borderLeft: `3px solid ${SEV_VAR[sel.severity]}` }}
              >
                <div className="font-medium">{sel.title}</div>
                {sel.detail ? (
                  <div className="mt-0.5 text-muted-foreground">
                    {sel.detail}
                  </div>
                ) : null}
              </div>
            </section>
          ) : null}
          <section>
            <SectionLabel>Summary</SectionLabel>
            {data.summary ? (
              <p className="text-[13px] leading-relaxed text-foreground/90">
                {data.summary}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">
                No narrative yet. It is generated once the session has enough
                activity.
              </p>
            )}
            {data.objective ? (
              <p className="mt-2 text-xs text-muted-foreground">
                {data.objective}
              </p>
            ) : null}
            <div className="mt-2 flex flex-wrap gap-1.5">
              {data.techniques.map((t) => (
                <span
                  key={`${t.technique_id}-${t.source}`}
                  title={t.name}
                  className="inline-flex items-center gap-1 rounded border border-primary/30 bg-primary/10 px-1.5 py-0.5 text-[10px] text-primary"
                >
                  <span className="font-mono">{t.technique_id}</span>
                  {t.tactic ?? t.name}
                </span>
              ))}
            </div>
          </section>
          <section>
            <SectionLabel>Scores</SectionLabel>
            <div className="space-y-1.5">
              {SCORE_LABELS.map(([k, label]) => (
                <ScoreBar key={k} label={label} score={data.scores[k]} />
              ))}
            </div>
          </section>
          {data.patientZero ? (
            <section>
              <SectionLabel>Patient zero</SectionLabel>
              {data.patientZero}
            </section>
          ) : null}
          <section>
            <SectionLabel>Source details</SectionLabel>
            <KeyValueRows rows={data.source} />
          </section>
          {data.process?.length ? (
            <section>
              <SectionLabel>Process details</SectionLabel>
              <KeyValueRows rows={data.process} />
            </section>
          ) : null}
          {data.files?.length ? (
            <section>
              <SectionLabel>Files written</SectionLabel>
              <ul className="space-y-1">
                {data.files.map((f) => (
                  <li
                    key={f}
                    className="rounded border bg-card px-2 py-1 font-mono text-[11px]"
                  >
                    {f}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}
        </TabsContent>
        <TabsContent value="scores">
          <ExplanationTab
            session={{
              score_explanations: data.explanations ?? {},
              scoring_version: data.scoringVersion ?? null,
            }}
          />
        </TabsContent>
        <TabsContent value="respond" className="space-y-5">
          {data.recommended?.length ? (
            <section>
              <SectionLabel>Recommended actions</SectionLabel>
              <ul className="list-disc space-y-1 pl-4 text-xs">
                {data.recommended.map((a) => (
                  <li key={a}>{a}</li>
                ))}
              </ul>
            </section>
          ) : null}
          <section>
            <SectionLabel>Prediction</SectionLabel>
            <PredictionTab prediction={data.prediction} />
          </section>
        </TabsContent>
        <TabsContent value="forensics">
          {data.rawEvents ? (
            <JsonViewer value={data.rawEvents} maxHeight="40rem" />
          ) : (
            <p className="text-xs text-muted-foreground">
              Raw events are not available for this view.
            </p>
          )}
        </TabsContent>
      </div>
    </Tabs>
  );
}

export function InvestigationView({ data }: { data: InvestigationData }) {
  const [view, setView] = useState<View>("both");
  const [selected, setSelected] = useState<string | null>(null);
  const showLeft = view !== "graph";
  const showGraph = view !== "details";
  const crumbs = useMemo(() => data.crumbs, [data.crumbs]);
  return (
    <div className="flex size-full flex-col bg-background">
      <div className="flex h-10 shrink-0 items-center gap-2 border-b px-3">
        <Link
          href={data.backHref}
          className="rounded-full border px-2 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
        >
          Back
        </Link>
        {crumbs.map((c, i) => (
          <span key={c} className="flex items-center gap-2">
            <ChevronRightIcon className="size-3 text-muted-foreground" />
            <span
              className={cn(
                "max-w-72 truncate rounded-full border px-2 py-0.5 text-[11px]",
                i === crumbs.length - 1
                  ? "bg-accent text-foreground"
                  : "text-muted-foreground",
              )}
            >
              {c}
            </span>
          </span>
        ))}
        <div className="ml-auto flex items-center gap-2">
          {data.agentHref ? (
            <Link
              href={data.agentHref}
              className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] text-foreground hover:bg-accent"
            >
              <BotIcon className="size-3" /> AI agent fingerprint
            </Link>
          ) : null}
          {data.operation ? (
            <Link
              href={data.operation.href}
              className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] text-foreground hover:bg-accent"
            >
              <WaypointsIcon className="size-3" /> {data.operation.label}
            </Link>
          ) : null}
          <Link
            href={data.backHref.replace(/\/[^/]*$/, "/lab")}
            className="text-muted-foreground hover:text-foreground"
            title="Replay in lab"
          >
            <FlaskConicalIcon className="size-3.5" />
          </Link>
          <div className="flex rounded-md border p-0.5 text-[11px]">
            {(
              [
                ["both", "Show both"],
                ["details", "Incident details"],
                ["graph", "Incident graph"],
              ] as [View, string][]
            ).map(([v, label]) => (
              <button
                key={v}
                type="button"
                onClick={() => setView(v)}
                className={cn(
                  "rounded px-2 py-0.5 text-muted-foreground",
                  view === v && "bg-accent text-foreground",
                )}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>
      <div className="flex min-h-0 flex-1">
        {showLeft ? (
          <>
            <aside
              className="flex min-h-0 flex-col border-r bg-sidebar"
              style={{ width: showGraph ? "22%" : "30%", minWidth: 240 }}
            >
              <LeftPane
                data={data}
                selected={selected}
                onSelect={setSelected}
              />
            </aside>
            <section
              className="flex min-h-0 flex-col border-r"
              style={{ width: showGraph ? "38%" : "70%" }}
            >
              <CenterPane data={data} selected={selected} />
            </section>
          </>
        ) : null}
        {showGraph ? (
          <section className="flex min-h-0 min-w-0 flex-1 flex-col">
            <div className="flex h-8 shrink-0 items-center border-b px-3">
              <span className="section-label">Incident graph</span>
            </div>
            <div className="min-h-0 flex-1">
              {data.graphLoading ? (
                <Skeleton className="size-full rounded-none" />
              ) : null}
              {data.graph && data.graph.nodes.length > 0 ? (
                <RadialGraph
                  graph={data.graph}
                  risk={data.risk}
                  edgeLabels={data.edgeLabels}
                />
              ) : null}
              {!data.graphLoading &&
              (!data.graph || data.graph.nodes.length === 0) ? (
                <p className="p-6 text-center text-xs text-muted-foreground">
                  No graph data yet.
                </p>
              ) : null}
            </div>
          </section>
        ) : null}
      </div>
    </div>
  );
}
