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


class AlertUpdate(Schema):
    status: AlertStatus

    @field_validator("status")
    @classmethod
    def _not_suppressed(cls, v: AlertStatus) -> AlertStatus:
        if v is AlertStatus.SUPPRESSED:
            raise ValueError("only a known-actor policy suppresses alerts; use false_positive")
        return v
