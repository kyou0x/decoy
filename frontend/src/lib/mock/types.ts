import type {
  Classification,
  SessionScores,
  Severity,
} from "@/client/types.gen";

// Local display view-models for geo data (the API has no geo yet).
export type GeoPoint = { lat: number; lng: number };

export type MockSite = GeoPoint & {
  id: string;
  name: string;
  region: string;
  kind: "honeypot" | "honeytoken" | "sensor";
};

export type MockOrigin = GeoPoint & {
  ip: string;
  city: string;
  country: string;
};

export type MockIncident = {
  id: string;
  title: string;
  classification: Classification;
  severity: Severity;
  /** 0..100 */
  score: number;
  eventCount: number;
  decoyCount: number;
  startedAt: string;
  origin: MockOrigin;
  siteId: string;
  /** Primary MITRE technique, e.g. T1552 */
  technique: string;
  assignee: string;
  status: "new" | "triaging" | "investigating" | "contained" | "closed";
  scores: SessionScores;
};
