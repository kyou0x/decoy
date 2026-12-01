"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import Globe, { type GlobeMethods } from "react-globe.gl";
import { MeshPhongMaterial } from "three";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import countries from "world-atlas/countries-110m.json";
import type { MockIncident, MockSite } from "@/lib/mock";
import { CLS_HEX, hexAlpha } from "./palette";

export type GlobePulse = {
  key: string;
  lat: number;
  lng: number;
  color: string;
};

type PointD = {
  lat: number;
  lng: number;
  color: string;
  alt: number;
  radius: number;
  label: string;
  incidentId: string;
};

type ArcD = {
  incident: MockIncident;
  startLat: number;
  startLng: number;
  endLat: number;
  endLng: number;
};

type RingD = {
  lat: number;
  lng: number;
  color: string;
  maxR: number;
  speed: number;
  period: number;
};

const SITE_HEX = "#7dd3fc";

function tooltip(html: string): string {
  return `<div style="padding:6px 9px;font:11px/1.4 Inter,sans-serif;background:#0d1119f2;border:1px solid #26304a;border-radius:6px;color:#e5e9f2;box-shadow:0 8px 24px #0008">${html}</div>`;
}

function siteElement(site: MockSite, hits: number): HTMLElement {
  const el = document.createElement("div");
  el.style.cssText =
    "transform:translate(-50%,-100%);pointer-events:none;display:flex;flex-direction:column;align-items:center;gap:2px";
  el.innerHTML = `
    <div style="display:flex;align-items:center;gap:5px;padding:2px 6px;border-radius:4px;background:#0b1220d9;border:1px solid #7dd3fc55;font:600 10px Inter,sans-serif;color:#e0f2fe;white-space:nowrap;box-shadow:0 0 12px #38bdf833">
      <svg width="10" height="10" viewBox="0 0 32 32"><path d="M16 2.5 27.7 9.25v13.5L16 29.5 4.3 22.75V9.25Z" fill="none" stroke="#7dd3fc" stroke-width="3"/><circle cx="16" cy="16" r="4" fill="#e0f2fe"/></svg>
      ${site.region}
      <span style="color:#fca5a5;font-family:'JetBrains Mono',monospace">${hits}</span>
    </div>
    <div style="width:1px;height:10px;background:linear-gradient(#7dd3fc,transparent)"></div>`;
  return el;
}

export default function ThreatGlobe({
  incidents,
  sites,
  selectedId,
  pulses,
  onSelect,
}: {
  incidents: MockIncident[];
  sites: MockSite[];
  selectedId: string | null;
  pulses: GlobePulse[];
  onSelect: (id: string | null) => void;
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
    return feature(topo, topo.objects.countries).features;
  }, []);

  const siteById = useMemo(() => new Map(sites.map((s) => [s.id, s])), [sites]);

  const hitsBySite = useMemo(() => {
    const m = new Map<string, number>();
    for (const i of incidents) m.set(i.siteId, (m.get(i.siteId) ?? 0) + 1);
    return m;
  }, [incidents]);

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

  // Initial camera, renderer and controls tuning.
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
    controls.autoRotate = selectedId === null;
    controls.autoRotateSpeed = 0.35;
  }, [selectedId]);

  const arcs = useMemo<ArcD[]>(
    () =>
      incidents.flatMap((i) => {
        const site = siteById.get(i.siteId);
        if (!site) return [];
        return [
          {
            incident: i,
            startLat: i.origin.lat,
            startLng: i.origin.lng,
            endLat: site.lat,
            endLng: site.lng,
          },
        ];
      }),
    [incidents, siteById],
  );

  const points = useMemo<PointD[]>(
    () =>
      incidents.map((i) => ({
        lat: i.origin.lat,
        lng: i.origin.lng,
        color: CLS_HEX[i.classification],
        alt: 0.008 + (i.score / 100) * 0.035,
        radius: selectedId === i.id ? 0.6 : 0.42,
        label: `<b>${i.origin.ip}</b><br/><span style="color:#94a3b8">${i.origin.city}, ${i.origin.country}</span><br/><span style="color:${CLS_HEX[i.classification]}">${i.classification.replace("_", " ")}</span> &middot; score ${i.score}`,
        incidentId: i.id,
      })),
    [incidents, selectedId],
  );

  const rings = useMemo<RingD[]>(() => {
    const base: RingD[] = sites.map((s) => ({
      lat: s.lat,
      lng: s.lng,
      color: SITE_HEX,
      maxR: 3.2,
      speed: 1.2,
      period: 2200,
    }));
    const sel = incidents.find((i) => i.id === selectedId);
    if (sel) {
      base.push({
        lat: sel.origin.lat,
        lng: sel.origin.lng,
        color: CLS_HEX[sel.classification],
        maxR: 6,
        speed: 2.5,
        period: 900,
      });
    }
    for (const p of pulses) {
      base.push({
        lat: p.lat,
        lng: p.lng,
        color: p.color,
        maxR: 5,
        speed: 3,
        period: 700,
      });
    }
    return base;
  }, [sites, incidents, selectedId, pulses]);

  const siteLabels = useMemo(
    () =>
      sites.map((s) => ({
        site: s,
        lat: s.lat,
        lng: s.lng,
        alt: 0.02,
        hits: hitsBySite.get(s.id) ?? 0,
      })),
    [sites, hitsBySite],
  );

  useEffect(() => {
    const sel = arcs.find((a) => a.incident.id === selectedId);
    if (!sel || !ref.current) return;
    let dLng = sel.endLng - sel.startLng;
    while (dLng > 180) dLng -= 360;
    while (dLng < -180) dLng += 360;
    ref.current.pointOfView(
      {
        lat: (sel.startLat + sel.endLat) / 2,
        lng: sel.startLng + dLng / 2,
        altitude: 2.15,
      },
      1200,
    );
  }, [selectedId, arcs]);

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
        onPointClick={(d: object) => onSelect((d as PointD).incidentId)}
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
        htmlElementsData={siteLabels}
        htmlLat="lat"
        htmlLng="lng"
        htmlAltitude="alt"
        htmlElement={(d: object) => {
          const s = d as (typeof siteLabels)[number];
          return siteElement(s.site, s.hits);
        }}
        htmlElementVisibilityModifier={(el: HTMLElement, visible: boolean) => {
          el.style.opacity = visible ? "1" : "0";
          el.style.transition = "opacity 250ms";
        }}
        arcsData={arcs}
        arcStartLat="startLat"
        arcStartLng="startLng"
        arcEndLat="endLat"
        arcEndLng="endLng"
        arcColor={(d: object) => {
          const a = d as ArcD;
          const hex = CLS_HEX[a.incident.classification];
          const dim = selectedId !== null && selectedId !== a.incident.id;
          return [
            hexAlpha(hex, dim ? 0.06 : 0.15),
            hexAlpha(hex, dim ? 0.15 : 1),
          ];
        }}
        arcStroke={(d: object) =>
          (d as ArcD).incident.id === selectedId ? 1.1 : 0.45
        }
        arcDashLength={0.55}
        arcDashGap={0.15}
        arcDashInitialGap={(d: object) =>
          (Number.parseInt((d as ArcD).incident.id.slice(-2), 10) % 5) / 5
        }
        arcDashAnimateTime={(d: object) =>
          (d as ArcD).incident.classification === "ai_agent" ? 1400 : 2600
        }
        arcAltitudeAutoScale={0.42}
        arcLabel={(d: object) => {
          const i = (d as ArcD).incident;
          const site = siteById.get(i.siteId);
          return tooltip(
            `<b>${i.title}</b><br/><span style="color:#94a3b8">${i.origin.ip} &rarr; ${site?.name ?? "decoy"}</span>`,
          );
        }}
        onArcClick={(d: object) => onSelect((d as ArcD).incident.id)}
      />
    </div>
  );
}
