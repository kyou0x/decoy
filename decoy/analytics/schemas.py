# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Analytics API schemas (health, hunts, patient zero, detector findings)."""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import Field

from decoy.analytics.types import FindingExplanation, HuntIndicators
from decoy.db.enums import DetectorKind, HuntStatus, HuntTrigger, IndicatorKind, Severity
from decoy.schemas import Schema, WorkspaceResourceRead


class TelemetryTableStats(Schema):
    table: str
    rows: int
    bytes: int
    latest: datetime | None = None
    """Last write to the table (newest data part)."""


class AnalyticsHealth(Schema):
    enabled: bool
    """`DECOY__CLICKHOUSE_URL` is set."""
    reachable: bool = False
    version: str | None = None
    error: str | None = None
    database: str | None = None
    tables: list[TelemetryTableStats] = Field(default_factory=list)
    detectors_enabled: bool = False
    window_rules: int = 0
    model_id: str | None = None
    """Supervised model in use (`DECOY__DETECTOR_MODEL_PATH`), when it loaded."""
    hunt_lookback_days: int
    hunts_queued: int = 0
    hunts_failed: int = 0


class HuntRead(WorkspaceResourceRead):
    session_id: uuid.UUID | None
    trigger: HuntTrigger
    status: HuntStatus
    indicators: HuntIndicators
    window_start: datetime
    window_end: datetime | None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    attempts: int
    error: str | None
    hit_count: int
    truncated: bool
    patient_zero_host: str | None
    patient_zero_first_seen: datetime | None


class HuntHitRead(Schema):
    id: uuid.UUID
    host_ip: str
    hostname: str
    internal: bool
    candidate_rank: int | None
    indicator_kind: IndicatorKind
    indicator: str
    telemetry: str
    first_seen_at: datetime
    last_seen_at: datetime
    count: int
    detail: str
    """Sample from telemetry (untrusted text)."""


class HuntDetail(HuntRead):
    hits: list[HuntHitRead]
    """Candidates first (by rank), then other hosts by first sighting."""


class HuntCreate(Schema):
    session_id: uuid.UUID


class PatientZeroCandidate(Schema):
    host: str
    """Address, or hostname when the address is unknown."""
    hostname: str
    first_seen_at: datetime
    last_seen_at: datetime
    count: int
    indicator_kinds: list[IndicatorKind]
    hunt_ids: list[uuid.UUID]


class PatientZero(Schema):
    """Earliest internal host across the hunts of a session or of an operation's sessions."""

    status: Literal["disabled", "pending", "none", "found"]
    """`disabled`: no ClickHouse; `pending`: no finished hunt yet; `none`: hunts finished
    without an internal candidate; `found`: `candidates[0]` is patient zero."""
    candidates: list[PatientZeroCandidate] = Field(default_factory=list)
    hunts: list[HuntRead] = Field(default_factory=list)


class FindingRead(WorkspaceResourceRead):
    alert_id: uuid.UUID | None
    detector: DetectorKind
    key: str
    host: str
    hostname: str
    window_start: datetime
    window_end: datetime
    severity: Severity
    score: float
    explanation: FindingExplanation
