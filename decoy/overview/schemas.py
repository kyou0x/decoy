# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Overview (dashboard) schemas."""

import uuid
from datetime import datetime
from enum import StrEnum

from decoy.alerts.schemas import AlertRead
from decoy.db.enums import Classification, DecoyType
from decoy.schemas import Schema


class OverviewWindow(StrEnum):
    """Time window of the overview; bucket size is 1h for 24h, 1d otherwise."""

    H24 = "24h"
    D7 = "7d"
    D30 = "30d"


class OverviewKpis(Schema):
    active_sessions: int
    ai_agent_sessions: int
    """Sessions classified `ai_agent` within the window."""
    open_alerts: int
    median_time_to_first_trigger_s: float | None
    """Median of (first event - decoy created_at) over decoys triggered in the window."""
    events_in_window: int
    active_decoys: int
    agents_fingerprinted: int = 0
    """Agent fingerprints with `last_seen_at` in the window."""
    tokens_burned_est: int = 0
    """Estimated attacker tokens burned by tarpits in the window (ceil(bytes / 4))."""


class TimeseriesPoint(Schema):
    bucket: datetime
    events: int
    canary_hits: int


class ClassificationTimeseriesPoint(Schema):
    bucket: datetime
    human: int
    script: int
    ai_agent: int
    unknown: int


class ClassificationCount(Schema):
    classification: Classification
    count: int


class TopDecoy(Schema):
    decoy_id: uuid.UUID
    name: str
    type: DecoyType
    trigger_count: int
    """Events in the window."""
    last_triggered_at: datetime | None


class TopActor(Schema):
    session_id: uuid.UUID
    actor_key: str
    classification: Classification
    src_ip: str | None
    malicious: int
    ai_agent: int
    event_count: int
    last_seen_at: datetime


class OverviewRead(Schema):
    window: OverviewWindow
    kpis: OverviewKpis
    events_timeseries: list[TimeseriesPoint]
    classification_breakdown: list[ClassificationCount]
    events_by_classification: list[ClassificationTimeseriesPoint]
    """Events per bucket per session classification (events joined to sessions)."""
    top_decoys: list[TopDecoy]
    top_actors: list[TopActor]
    recent_alerts: list[AlertRead]
