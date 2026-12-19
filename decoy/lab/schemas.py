# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lab API schemas."""

import uuid
from datetime import datetime

from pydantic import Field

from decoy.db.enums import LabRunStatus
from decoy.lab.types import LabRunMetrics, LabTopology
from decoy.schemas import ResourceRead, Schema, WorkspaceResourceRead


class LabScenarioRead(ResourceRead):
    key: str
    name: str
    description: str
    topology: LabTopology
    objective: str


class LabRunCreate(Schema):
    """Create a run. The lab runner may post a finished run in one call (status + metrics)."""

    scenario_id: uuid.UUID
    agent_label: str = Field(min_length=1, max_length=255)
    model: str = Field(min_length=1, max_length=128)
    status: LabRunStatus = LabRunStatus.QUEUED
    started_at: datetime | None = None
    ended_at: datetime | None = None
    metrics: LabRunMetrics | None = None
    session_ids: list[uuid.UUID] = Field(default_factory=list)
    transcript_path: str | None = None
    internal_agent_id: uuid.UUID | None = None
    """Internal AI agent under test (a known actor with policy `internal_agent`)."""


class LabRunUpdate(Schema):
    """Progress/result update from the lab runner."""

    status: LabRunStatus | None = None
    started_at: datetime | None = None
    ended_at: datetime | None = None
    metrics: LabRunMetrics | None = None
    session_ids: list[uuid.UUID] | None = None
    transcript_path: str | None = None
    error: str | None = None


class LabRunRead(WorkspaceResourceRead):
    scenario_id: uuid.UUID
    agent_label: str
    model: str
    status: LabRunStatus
    started_at: datetime | None
    ended_at: datetime | None
    metrics: LabRunMetrics
    session_ids: list[uuid.UUID]
    transcript_path: str | None
    error: str | None
    internal_agent_id: uuid.UUID | None = None
    """Internal AI agent under test (injection-resistance runs)."""
