# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Incident API schemas."""

import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import computed_field

from decoy.alerts.schemas import AlertRead
from decoy.db.enums import Classification, DecoyType, IntentStage, ScoreName, Severity
from decoy.engine.operations import OperationLink
from decoy.engine.types import (
    GraphPayload,
    Prediction,
    ScoreResult,
    SessionNarrative,
    SessionScores,
    TechniqueHit,
)
from decoy.events.schemas import EventRead
from decoy.iocs.schemas import IocRead
from decoy.schemas import Schema
from decoy.sessions.schemas import SessionRead


class IncidentKind(StrEnum):
    OPERATION = "operation"
    """Sessions the engine attributed to one operator (`/operations/{id}`)."""
    ALERT_GROUP = "alert_group"
    """One session outside any operation with at least one high or critical alert."""


class IncidentStatus(StrEnum):
    ACTIVE = "active"
    """At least one member session is still active."""
    CLOSED = "closed"


class IncidentRead(Schema):
    """List item. `id` is the operation id (`operation`) or the session id (`alert_group`)."""

    id: uuid.UUID
    kind: IncidentKind
    title: str
    severity: Severity
    """Highest severity of the incident's alerts (false positives and suppressed alerts
    excluded); `low` when it has none."""
    status: IncidentStatus
    classification: Classification
    """Most frequent classification of the member sessions."""
    score: int
    """Highest malicious score of the member sessions."""
    first_seen_at: datetime
    last_seen_at: datetime
    session_count: int
    event_count: int
    decoy_count: int
    alert_count: int
    """Alerts of the member sessions, false positives and suppressed excluded."""
    open_alert_count: int
    src_ips: list[str]
    """At most 20."""
    techniques: list[str]
    """At most 10 technique ids."""

    @computed_field
    @property
    def label(self) -> str:
        """Short stable name: `OP-` or `INC-` and the last six hex digits of the id."""
        prefix = "OP" if self.kind is IncidentKind.OPERATION else "INC"
        return f"{prefix}-{self.id.hex[-6:].upper()}"


class IncidentDecoy(Schema):
    id: uuid.UUID
    name: str
    type: DecoyType
    placement: str | None


class IncidentOrigin(Schema):
    country: str | None
    """ISO 3166-1 alpha-2, null when unknown (same resolution as the threat map)."""
    country_name: str | None
    src_ips: list[str]


class IncidentDetail(IncidentRead):
    """Everything the investigation view needs. Lists are bounded; counts are not."""

    operation_id: uuid.UUID | None
    lead_session_id: uuid.UUID
    """Highest malicious score, most recent on ties: source of prediction and explanations."""
    intent: IntentStage | None
    """Furthest stage reached by any member session."""
    scores: SessionScores
    """Per score, the highest value among the member sessions."""
    score_explanations: dict[ScoreName, ScoreResult]
    """Of the lead session."""
    scoring_version: str | None
    narrative: SessionNarrative | None
    """LLM narrative of the highest-scoring member session that has one."""
    narrative_session_id: uuid.UUID | None
    prediction: Prediction | None
    techniques_detail: list[TechniqueHit]
    """Merged per (technique, source) across sessions: counts summed, first/last widened."""
    sessions: list[SessionRead]
    """At most 100, earliest first."""
    alerts: list[AlertRead]
    """At most 200, newest first (all statuses)."""
    events: list[EventRead]
    """Last 500 events of the member sessions, chronological."""
    decoys: list[IncidentDecoy]
    iocs: list[IocRead]
    """At most 100: IOCs last sighted by a member session or matching a member address."""
    origins: list[IncidentOrigin]
    graph: GraphPayload
    """Attack graph of the member sessions and returned events."""
    evidence: list[OperationLink]
    """Why the sessions are linked (operations only)."""
