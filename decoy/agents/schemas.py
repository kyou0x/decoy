# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Agent fingerprint API schemas. Every `claimed_*`, objective, tool and disclosure value is
untrusted self-reported text: clients render it as quoted monospace text, never as HTML."""

import uuid
from datetime import datetime

from decoy.agents.types import Disclosure, LayerCounts, LureLayer, TokenRatio
from decoy.iocs.schemas import IocRead
from decoy.schemas import Schema, WorkspaceResourceRead
from decoy.sessions.schemas import SessionRead

__all__ = ["AgentDisclosureRead", "AgentFingerprintDetail", "AgentFingerprintRead"]

AGENT_DETAIL_SESSIONS_MAX = 50
AGENT_DETAIL_IOCS_MAX = 200
AGENT_DETAIL_DISCLOSURES_MAX = 50


class AgentFingerprintRead(WorkspaceResourceRead):
    """List item (`GET /workspaces/{id}/agents`), sorted by `last_seen_at` desc."""

    fingerprint_key: str
    first_seen_at: datetime
    last_seen_at: datetime
    claimed_model: str | None
    claimed_provider: str | None
    claimed_framework: str | None
    claimed_framework_version: str | None
    claimed_operator: str | None
    ja4h: str | None
    ua_family: str | None
    objectives: list[str]
    tools: list[str]
    susceptibility: LayerCounts
    """Count per layer L0..L4 (the UI's L0-L4 pills)."""
    max_layer: LureLayer | None
    """Highest layer with a non-zero count (derived)."""
    tokens_burned_est: int
    """Estimated: ceil(tarpit bytes / bytes per token) summed over sessions."""
    tokens_ratio: TokenRatio
    """Bytes per token the workspace's current lab calibration applies to `claimed_model`
    (the default 4 when its family is not calibrated). Each session's own ratio is in
    `SessionRead.features.tokens_ratio`, fixed when the session was last processed."""
    session_count: int


class AgentDisclosureRead(Schema):
    """One L2 disclosure event of this agent."""

    event_id: uuid.UUID
    session_id: uuid.UUID | None
    occurred_at: datetime
    disclosure: Disclosure


class AgentFingerprintDetail(AgentFingerprintRead):
    """`GET /workspaces/{id}/agents/{agent_id}`."""

    sessions: list[SessionRead]
    """Most recent first, at most 50."""
    iocs: list[IocRead]
    """Highest confidence first, at most 200."""
    disclosures: list[AgentDisclosureRead]
    """Most recent first, at most 50."""
