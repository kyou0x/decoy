# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Session API schemas (incl. scores, graph, prediction, narrative)."""

import uuid
from datetime import datetime

from pydantic import Field

from decoy.db.enums import (
    Classification,
    EngagementStrategy,
    IntentStage,
    ScoreName,
    SessionStatus,
    UseSignal,
)
from decoy.engine.types import (
    GraphPayload,
    Prediction,
    ScoreResult,
    SessionFeatures,
    SessionNarrative,
    SessionScores,
    TechniqueHit,
)
from decoy.schemas import Schema, WorkspaceResourceRead

__all__ = [
    "GraphPayload",
    "SessionDetail",
    "SessionNarrative",
    "SessionRead",
]


class SessionRead(WorkspaceResourceRead):
    """List item."""

    actor_key: str
    credential_lineage: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    event_count: int
    status: SessionStatus
    classification: Classification
    intent: IntentStage | None = None
    """recon, access or abuse; `None` before the engine analyzed the session."""
    src_ips: list[str]
    decoy_ids: list[uuid.UUID]
    scores: SessionScores
    scoring_version: str | None
    agent_fingerprint_id: uuid.UUID | None = None
    """Attributed agent fingerprint (see `/agents/{id}`)."""
    known_actor_id: uuid.UUID | None = None
    """Known actor every event of the session matched (see `/known-actors/{id}`)."""
    operation_id: uuid.UUID | None = None
    """Operation the session was attributed to (see `/operations/{id}`)."""
    engagement_strategy: EngagementStrategy | None = None
    """Engine-assigned engagement served to sensors while the session is active (`observe`,
    `attribute`, `burn`); null for known actors and lure-exempt clients."""


class IntentDetail(Schema):
    reasons: list[str] = Field(default_factory=list)
    """Techniques and signals that set the stage, most severe first."""
    use_signals: list[UseSignal] = Field(default_factory=list)
    """Decoy uses; alerts with any of them are never suppressed."""


class SessionDetail(SessionRead):
    intent_detail: IntentDetail | None = None
    engagement_reason: str | None = None
    """Rule that set `engagement_strategy`."""
    features: SessionFeatures
    score_explanations: dict[ScoreName, ScoreResult]
    techniques: list[TechniqueHit]
    predicted_next: Prediction | None
    narrative: str | None
    narrative_model: str | None
    narrative_details: SessionNarrative | None
    narrative_generated_at: datetime | None
    similar_session_ids: list[uuid.UUID]


class NarrativeRegenerate(Schema):
    """Body of `POST .../sessions/{id}/narrative`."""

    model: str | None = None
    """Override `DECOY__LLM_MODEL` for this call."""
