// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Globe, { type GlobeMethods } from "react-globe.gl";
import { MeshPhongMaterial } from "three";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countries from "world-atlas/countries-110m.json";
import type { ThreatOrigin } from "@/client/types.gen";
import { dominantClass, esc, originKey, originName } from "./origins";
import { CLS_HEX, hexAlpha } from "./palette";

export type GlobePulse = {
  key: string;
  lat: number;
  lng: number;
  color: string;
};

type Located = ThreatOrigin & { lat: number; lng: number };

type PointD = {
  key: string;
  lat: number;
  lng: number;
  color: string;
  alt: number;
  radius: number;
  label: string;
};

type RingD = {
  lat: number;
  lng: number;
  color: string;
  maxR: number;
  speed: number;
  period: number;
};

type LabelD = { key: string; lat: number; lng: number; text: string };

const LABELS = 8;

function tooltip(html: string): string {
  return `<div style="padding:6px 9px;font:11px/1.4 Inter,sans-serif;background:#0d1119f2;border:1px solid #26304a;border-radius:6px;color:#e5e9f2;box-shadow:0 8px 24px #0008">${html}</div>`;
}

function labelElement(text: string): HTMLElement {
  const el = document.createElement("div");
  el.style.cssText =
    "transform:translate(-50%,-140%);pointer-events:none;padding:1px 5px;border-radius:4px;background:#0b1220d9;border:1px solid #7dd3fc40;font:600 10px 'JetBrains Mono',monospace;color:#e0f2fe;white-space:nowrap";
  el.textContent = text;
  return el;
}

function located(o: ThreatOrigin): o is Located {
  return o.lat !== null && o.lng !== null;
}

export default function ThreatGlobe({
  origins,
  selectedKey,
  highlighted,
  pulses,
  onSelect,
}: {
  origins: ThreatOrigin[];
  selectedKey: string | null;
  highlighted: Set<string>;
  pulses: GlobePulse[];
  onSelect: (key: string | null) => void;
}) {
  const ref = useRef<GlobeMethods | undefined>(undefined);
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 800, h: 600 });
  const material = useMemo(
    () =>
      new MeshPhongMaterial({
        color: "#060b16",
        emissive: "#0a1836",
        emissiveIntensity: 0.4,
        shininess: 8,
      }),
    [],
  );

  const land = useMemo(() => {
    const topo = countries as unknown as Topology<{
      countries: GeometryCollection;
    }>;
    // h3-js 4.5 `polygonToCells` throws (code 1) on the 110m North Korea shape at
    // resolution 3, which surfaces as an uncaught runtime error; skip its land dots.
    return feature(topo, topo.objects.countries).features.filter(
      (f) => f.id !== "408",
    );
  }, []);

  const placed = useMemo(() => origins.filter(located), [origins]);

  useEffect(() => {
    const el = box.current;
    if (!el) return;
    const ro = new ResizeObserver(() =>
      setSize({ w: el.clientWidth, h: el.clientHeight }),
    );
    ro.observe(el);
    setSize({ w: el.clientWidth, h: el.clientHeight });
    return () => ro.disconnect();
  }, []);

  // Initial camera and controls tuning.
  useEffect(() => {
    const g = ref.current;
    if (!g) return;
    g.pointOfView({ lat: 22, lng: 10, altitude: 2.35 }, 0);
    const controls = g.controls();
    controls.enableZoom = true;
    controls.minDistance = 180;
    controls.maxDistance = 520;
  }, []);

  useEffect(() => {
    const controls = ref.current?.controls();
    if (!controls) return;
    controls.autoRotate = selectedKey === null && highlighted.size === 0;
    controls.autoRotateSpeed = 0.35;
  }, [selectedKey, highlighted]);

  useEffect(() => {
    const sel = placed.find((o) => originKey(o) === selectedKey);
    if (!sel || !ref.current) return;
    ref.current.pointOfView({ lat: sel.lat, lng: sel.lng, altitude: 2 }, 1000);
  }, [selectedKey, placed]);

  const points = useMemo<PointD[]>(() => {
    const max = Math.max(1, ...placed.map((o) => o.events));
    return placed.map((o) => {
      const key = originKey(o);
      const cls = dominantClass(o);
      const focus = key === selectedKey || highlighted.has(key);
      return {
        key,
        lat: o.lat,
        lng: o.lng,
        color: CLS_HEX[cls],
        alt: 0.01 + (Math.log1p(o.events) / Math.log1p(max)) * 0.12,
        radius: focus ? 0.75 : 0.35 + Math.min(0.3, o.sessions / 40),
        label: `<b>${esc(originName(o))}</b><br/><span style="color:#94a3b8">${o.events} events &middot; ${o.sessions} sessions &middot; ${o.src_ip_count} addresses</span><br/><span style="color:${CLS_HEX[cls]}">${cls.replace("_", " ")}</span>${o.live_sessions ? ` &middot; <span style="color:#34d399">${o.live_sessions} live</span>` : ""}`,
      };
    });
  }, [placed, selectedKey, highlighted]);

  const rings = useMemo<RingD[]>(() => {
    const out: RingD[] = [];
    for (const o of placed) {
      const key = originKey(o);
      const color = CLS_HEX[dominantClass(o)];
      if (key === selectedKey || highlighted.has(key)) {
        out.push({
          lat: o.lat,
          lng: o.lng,
          color,
          maxR: 6,
          speed: 2.5,
          period: 900,
        });
      } else if (o.live_sessions > 0) {
        out.push({
          lat: o.lat,
          lng: o.lng,
          color,
          maxR: 3.2,
          speed: 1.2,
          period: 2200,
        });
      }
    }
    for (const p of pulses) {
      out.push({
        lat: p.lat,
        lng: p.lng,
        color: p.color,
        maxR: 5,
        speed: 3,
        period: 700,
      });
    }
    return out;
  }, [placed, selectedKey, highlighted, pulses]);

  const labels = useMemo<LabelD[]>(
    () =>
      [...placed]
        .sort((a, b) => b.events - a.events)
        .slice(0, LABELS)
        .map((o) => ({
          key: originKey(o),
          lat: o.lat,
          lng: o.lng,
          text: `${o.country ?? "?"} ${o.events}`,
        })),
    [placed],
  );

  return (
    <div ref={box} className="absolute inset-0">
      <Globe
        ref={ref}
        width={size.w}
        height={size.h}
        backgroundColor="rgba(0,0,0,0)"
        globeMaterial={material}
        showAtmosphere
        atmosphereColor="#3b5bff"
        atmosphereAltitude={0.2}
        showGraticules
        hexPolygonsData={land}
        hexPolygonResolution={3}
        hexPolygonMargin={0.55}
        hexPolygonUseDots
        hexPolygonColor={() => "#3a4f7a"}
        hexPolygonAltitude={0.003}
        onGlobeClick={() => onSelect(null)}
        pointsData={points}
        pointLat="lat"
        pointLng="lng"
        pointColor="color"
        pointAltitude="alt"
        pointRadius="radius"
        pointResolution={12}
        pointsMerge={false}
        pointLabel={(d: object) => tooltip((d as PointD).label)}
        onPointClick={(d: object) => onSelect((d as PointD).key)}
        ringsData={rings}
        ringLat="lat"
        ringLng="lng"
        ringColor={(d: object) => {
          const r = d as RingD;
          return (t: number) => hexAlpha(r.color, (1 - t) * 0.9);
        }}
        ringMaxRadius="maxR"
        ringPropagationSpeed="speed"
        ringRepeatPeriod="period"
        ringAltitude={0.004}
        htmlElementsData={labels}
        htmlLat="lat"
        htmlLng="lng"
        htmlAltitude={0.02}
        htmlElement={(d: object) => labelElement((d as LabelD).text)}
        htmlElementVisibilityModifier={(el: HTMLElement, visible: boolean) => {
          el.style.opacity = visible ? "1" : "0";
          el.style.transition = "opacity 250ms";
        }}
      />
    </div>
  );
}
