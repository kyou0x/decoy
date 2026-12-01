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


class IntegrationUpdate(Schema):
    """Partial update. A secret field sent as the masked value `**********` keeps its stored value."""

    name: str | None = Field(default=None, min_length=1, max_length=255)
    config: IntegrationConfig | None = None
    enabled: bool | None = None
    min_severity: Severity | None = None


class IntegrationRead(WorkspaceResourceRead):
    type: IntegrationType
    name: str
    config: IntegrationConfig
    """Secrets are masked."""
    enabled: bool
    min_severity: Severity
    last_status: DeliveryStatus | None
    last_status_at: datetime | None
    last_error: str | None


class IntegrationTestResult(Schema):
    status: DeliveryStatus
    status_code: int | None = None
    detail: str
    latency_ms: int
