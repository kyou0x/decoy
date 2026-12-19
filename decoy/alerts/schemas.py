# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Alert API schemas."""

import uuid
from datetime import datetime

from pydantic import field_validator

from decoy.db.enums import ActorPolicy, AlertSource, AlertStatus, Severity
from decoy.schemas import Schema, WorkspaceResourceRead


class AlertRead(WorkspaceResourceRead):
    session_id: uuid.UUID | None
    decoy_id: uuid.UUID | None
    rule_id: uuid.UUID | None
    rule_key: str
    source: AlertSource
    title: str
    severity: Severity
    status: AlertStatus
    summary: str
    techniques: list[str]
    event_ids: list[uuid.UUID]
    acknowledged_by: uuid.UUID | None
    acknowledged_at: datetime | None
    resolved_at: datetime | None
    known_actor_id: uuid.UUID | None = None
    """Known actor the session matched when the alert was raised."""
    policy: ActorPolicy | None = None
    """Known-actor policy applied: `suppress`, `downgrade` or `tag`."""
    original_severity: Severity | None = None
    """Severity before a downgrade."""


class RuleTriageStats(Schema):
    rule_key: str
    total: int
    open: int
    acknowledged: int
    resolved: int
    false_positive: int
    suppressed: int
    false_positive_rate: float | None
    """`false_positive / (resolved + false_positive)`; null until something was triaged."""


class AlertStats(Schema):
    """Triage feedback over the last `days` days (by alert creation time)."""

    days: int
    rules: list[RuleTriageStats]
    """One row per rule key (`score:<name>` for score thresholds), most alerts first."""
    by_policy: dict[ActorPolicy, int]
    """Alerts a known-actor or workspace policy suppressed, downgraded or tagged."""


class AlertUpdate(Schema):
    status: AlertStatus

    @field_validator("status")
    @classmethod
    def _not_suppressed(cls, v: AlertStatus) -> AlertStatus:
        if v is AlertStatus.SUPPRESSED:
            raise ValueError("only a known-actor policy suppresses alerts; use false_positive")
        return v
