# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Threat map API schemas."""

import uuid
from datetime import datetime

from decoy.db.enums import Classification, DecoyType, Severity
from decoy.schemas import Schema


class TechniqueCount(Schema):
    technique_id: str
    name: str | None
    sessions: int
    """Sessions in scope that showed the technique."""


class DecoyCount(Schema):
    decoy_id: uuid.UUID
    name: str
    type: DecoyType
    events: int
    sessions: int


class ThreatOrigin(Schema):
    """Activity from one source country in the window."""

    country: str | None
    """ISO 3166-1 alpha-2; null when no source resolved it (unknown origin)."""
    country_name: str | None
    lat: float | None
    lng: float | None
    """Approximate country position (Natural Earth label point); null when unknown."""
    events: int
    sessions: int
    live_sessions: int
    """Member sessions still active."""
    src_ip_count: int
    src_ips: list[str]
    """Busiest source addresses, at most 10."""
    by_classification: dict[Classification, int]
    """Sessions per classification."""
    by_severity: dict[Severity, int]
    """Sessions per highest alert severity (sessions without alerts are not counted)."""
    max_score: int
    """Highest malicious score among the sessions."""
    techniques: list[TechniqueCount]
    """At most 5, most sessions first."""
    decoys: list[DecoyCount]
    """At most 5, most events first."""
    last_seen_at: datetime


class ThreatSession(Schema):
    """One recent session for the live feed."""

    session_id: uuid.UUID
    src_ip: str
    """Busiest source address of the session in the window."""
    country: str | None
    lat: float | None
    lng: float | None
    classification: Classification
    severity: Severity | None
    """Highest alert severity; null when the session raised no alert."""
    score: int
    live: bool
    events: int
    decoy_name: str | None
    """Most hit decoy in the window."""
    operation_id: uuid.UUID | None
    last_seen_at: datetime


class ThreatMapTotals(Schema):
    events: int
    sessions: int
    live_sessions: int
    src_ips: int
    countries: int
    """Distinct resolved countries (unknown not counted)."""
    unknown_events: int
    """Events whose source country could not be resolved."""


class ThreatMapRead(Schema):
    """`GET /workspaces/{id}/threat-map`: activity by source country since `since`."""

    since: datetime
    """Effective window start (defaults to 24 hours, clamped to 30 days)."""
    generated_at: datetime
    totals: ThreatMapTotals
    by_classification: dict[Classification, int]
    by_severity: dict[Severity, int]
    origins: list[ThreatOrigin]
    """At most 100, most events first. `origin_count` is the untruncated count."""
    origin_count: int
    techniques: list[TechniqueCount]
    """At most 10."""
    decoys: list[DecoyCount]
    """At most 10, most events first."""
    recent: list[ThreatSession]
    """At most 30 sessions, most recent event first."""
