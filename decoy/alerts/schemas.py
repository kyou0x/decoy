"""Alert API schemas."""

import uuid
from datetime import datetime

from decoy.db.enums import AlertSource, AlertStatus, Severity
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


class AlertUpdate(Schema):
    status: AlertStatus
