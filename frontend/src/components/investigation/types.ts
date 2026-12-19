// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Victor Guedes De Lima and the Decoy contributors

import type {
  Classification,
  GraphPayload,
  IntentStage,
  Prediction,
  ScoreName,
  ScoreResult,
  SessionScores,
  Severity,
  TechniqueHit,
} from "@/client/types.gen";

// View-models for the investigation layout. Shared by the session and incident
// pages so both render through one component.
export type TimelineItem = {
  id: string;
  at: string;
  title: string;
  detail?: string;
  severity: Severity;
  /** 0..1, drives the thin progress bar on the card. */
  weight: number;
  tags?: string[];
};

export type KeyValue = [label: string, value: string];

export type InvestigationData = {
  title: string;
  crumbs: string[];
  classification: Classification;
  intent?: IntentStage | null;
  intentReasons?: string[];
  status: string;
  timeline: TimelineItem[];
  timelineLoading?: boolean;
  summary?: string;
  objective?: string | null;
  recommended?: string[];
  scores: SessionScores;
  explanations?: { [key in ScoreName]?: ScoreResult };
  scoringVersion?: string | null;
  techniques: TechniqueHit[];
  source: KeyValue[];
  process?: KeyValue[];
  files?: string[];
  prediction: Prediction | null;
  graph: GraphPayload | null;
  graphLoading?: boolean;
  /** Per node risk 0..1. Falls back to a degree-based estimate. */
  risk?: Record<string, number>;
  /** Edge id to display label. Falls back to the edge kind. */
  edgeLabels?: Record<string, string>;
  backHref: string;
  agentHref?: string;
  operation?: { href: string; label: string };
  /** Earliest internal host found by the telemetry retro-hunt (live sessions only). */
  patientZero?: React.ReactNode;
  rawEvents?: unknown;
};
