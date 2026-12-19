# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Integration API schemas."""

from datetime import datetime

from pydantic import Field

from decoy.db.enums import DeliveryStatus, IntegrationType, Severity
from decoy.integrations.types import IntegrationConfig
from decoy.schemas import Schema, WorkspaceResourceRead


class IntegrationCreate(Schema):
    name: str = Field(min_length=1, max_length=255)
    config: IntegrationConfig
    enabled: bool = True
    min_severity: Severity = Severity.MEDIUM
    send_iocs: bool = False
    """Also push IOC changes (`ioc.upserted`, `ioc.revoked`); webhook, Splunk HEC, syslog.
    Only changes after enabling are sent; use TAXII or the export for the backlog."""
    ioc_min_confidence: int = Field(default=60, ge=0, le=100)
    send_ai_findings: bool = False
    """Also deliver new AI findings (`ai_finding.created`): an internal AI agent obeyed a
    lure. Only findings created after enabling are sent."""


class IntegrationUpdate(Schema):
    """Partial update. A secret field sent as the masked value `**********` keeps its stored value."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    config: IntegrationConfig | None = None
    enabled: bool | None = None
    min_severity: Severity | None = None
    send_iocs: bool | None = None
    ioc_min_confidence: int | None = Field(default=None, ge=0, le=100)
    send_ai_findings: bool | None = None


class IntegrationRead(WorkspaceResourceRead):
    type: IntegrationType
    name: str
    config: IntegrationConfig
    """Secrets are masked."""
    enabled: bool
    min_severity: Severity
    send_iocs: bool
    ioc_min_confidence: int
    send_ai_findings: bool
    last_status: DeliveryStatus | None
    last_status_at: datetime | None
    last_error: str | None


class IntegrationTestResult(Schema):
    status: DeliveryStatus
    status_code: int | None = None
    detail: str
    latency_ms: int
