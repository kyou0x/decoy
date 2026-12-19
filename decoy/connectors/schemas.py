# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector API schemas."""

import uuid
from datetime import date, datetime
from typing import Any

from pydantic import Field, JsonValue

from decoy.connectors.sdk import Capability
from decoy.db.enums import ActionMode, ConnectorActionStatus, DeliveryStatus, IocType, Severity
from decoy.schemas import Schema, WorkspaceResourceRead


class ConnectorKind(Schema):
    """One entry of the catalog (built-in or plugin)."""

    key: str
    name: str
    description: str
    homepage: str
    terms: str
    capabilities: list[Capability]
    enrich_types: list[IocType]
    share_actions: list[str]
    respond_actions: list[str]
    config_schema: dict[str, JsonValue]
    """JSON Schema of the config; secret fields have `"format": "password"`."""


class ConnectorCreate(Schema):
    kind: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=128)
    config: dict[str, Any] = Field(default_factory=dict)
    """Validated against the kind's config schema."""
    enabled: bool = True
    mode: ActionMode = ActionMode.DRY_RUN
    """Share/respond only. `auto` requires the workspace allowlist (block feed settings)."""
    min_severity: Severity = Severity.HIGH
    daily_quota: int = Field(default=500, ge=1, le=100_000)


class ConnectorUpdate(Schema):
    """Partial update. Secret fields sent as `**********` keep their stored value."""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    config: dict[str, Any] | None = None
    enabled: bool | None = None
    mode: ActionMode | None = None
    min_severity: Severity | None = None
    daily_quota: int | None = Field(default=None, ge=1, le=100_000)


class ConnectorRead(WorkspaceResourceRead):
    kind: str
    name: str
    config: dict[str, Any]
    """Secrets masked."""
    enabled: bool
    mode: ActionMode
    min_severity: Severity
    daily_quota: int
    usage_day: date | None
    usage_count: int
    last_status: DeliveryStatus | None
    last_status_at: datetime | None
    last_error: str | None
    capabilities: list[Capability]
    available: bool
    """False when the connector's code is no longer installed (plugin removed)."""


class ConnectorActionRead(WorkspaceResourceRead):
    connector_id: uuid.UUID
    capability: str
    action: str
    target_type: IocType
    target: str
    alert_id: uuid.UUID | None
    session_id: uuid.UUID | None
    request: dict[str, Any]
    status: ConnectorActionStatus
    decided_by: uuid.UUID | None
    decided_at: datetime | None
    executed_at: datetime | None
    detail: str | None
    external_id: str | None


class ConnectorActionDecision(Schema):
    approve: bool
    """True approves (or retries a failed action), false rejects."""


class IocEnrichmentRead(Schema):
    connector_id: uuid.UUID
    connector_name: str
    verdict: str
    score: int | None
    tags: list[str]
    summary: str
    data: dict[str, Any]
    fetched_at: datetime
    expires_at: datetime
