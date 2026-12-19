# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Integration CRUD with Fernet-encrypted secrets, and test delivery."""

import time
import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from pydantic import SecretStr, TypeAdapter
from sqlalchemy import select

from decoy import crypto, json_codec
from decoy.audit.service import record
from decoy.db.enums import DeliveryStatus, IntegrationType
from decoy.db.models import Integration
from decoy.integrations.schemas import (
    IntegrationCreate,
    IntegrationRead,
    IntegrationTestResult,
    IntegrationUpdate,
)
from decoy.integrations.types import SECRET_FIELDS, IntegrationConfig
from decoy.service import BaseWorkspaceService

MASK = "**********"
_adapter: TypeAdapter[IntegrationConfig] = TypeAdapter(IntegrationConfig)


def encrypt_config(
    config: IntegrationConfig, previous: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Dump to a JSON dict with secret fields encrypted; masked values keep `previous`."""
    data = config.model_dump(mode="python")
    for field in SECRET_FIELDS[config.type]:
        value = data.get(field)
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if value is None:
            data[field] = None
        elif value == MASK and previous is not None and previous.get(field):
            data[field] = previous[field]
        else:
            data[field] = crypto.encrypt(value)
    return json_codec.loads(json_codec.dumps(data))


def decrypt_config(stored: dict[str, Any]) -> IntegrationConfig:
    data = dict(stored)
    for field in SECRET_FIELDS[IntegrationType(data["type"])]:
        if data.get(field):
            data[field] = crypto.decrypt(data[field])
    return _adapter.validate_python(data)


IOC_PUSH_TYPES = frozenset(
    {IntegrationType.WEBHOOK, IntegrationType.SPLUNK_HEC, IntegrationType.SYSLOG}
)
"""Integration types that can receive IOCs (Slack is for people, not indicator streams)."""


def _set_send_iocs(row: Integration, on: bool) -> None:
    """Turning IOC push on starts from now: the backlog is for TAXII or the export."""
    if on and row.type not in IOC_PUSH_TYPES:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            f"{row.type.value} integrations cannot receive IOCs; use a webhook, Splunk HEC"
            " or syslog integration",
        )
    if on and not row.send_iocs:
        row.ioc_cursor_at, row.ioc_cursor_id = datetime.now(UTC), None
    row.send_iocs = on


def to_read(row: Integration) -> IntegrationRead:
    return IntegrationRead(
        id=row.id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        workspace_id=row.workspace_id,
        type=row.type,
        name=row.name,
        config=decrypt_config(row.config),
        enabled=row.enabled,
        min_severity=row.min_severity,
        send_iocs=row.send_iocs,
        ioc_min_confidence=row.ioc_min_confidence,
        send_ai_findings=row.send_ai_findings,
        last_status=row.last_status,
        last_status_at=row.last_status_at,
        last_error=row.last_error,
    )


class IntegrationService(BaseWorkspaceService):
    service_name = "integrations"

    async def _row(self, integration_id: uuid.UUID) -> Integration:
        row = await self.session.scalar(
            select(Integration).where(
                Integration.id == integration_id, Integration.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Integration not found")
        return row

    async def list(self) -> list[IntegrationRead]:
        rows = await self.session.scalars(
            select(Integration)
            .where(Integration.workspace_id == self.workspace_id)
            .order_by(Integration.created_at)
        )
        return [to_read(r) for r in rows]

    async def get(self, integration_id: uuid.UUID) -> IntegrationRead:
        return to_read(await self._row(integration_id))

    async def create(self, params: IntegrationCreate) -> IntegrationRead:
        row = Integration(
            workspace_id=self.workspace_id,
            type=params.config.type,
            name=params.name,
            config=encrypt_config(params.config),
            enabled=params.enabled,
            min_severity=params.min_severity,
            ioc_min_confidence=params.ioc_min_confidence,
            send_ai_findings=params.send_ai_findings,
        )
        _set_send_iocs(row, params.send_iocs)
        self.session.add(row)
        await self.session.flush()
        await record(
            self.session, self.role, "integration.create", "integration", row.id,
            meta={"type": row.type.value},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(row)
        return to_read(row)

    async def update(self, integration_id: uuid.UUID, params: IntegrationUpdate) -> IntegrationRead:
        row = await self._row(integration_id)
        if params.name is not None:
            row.name = params.name
        if params.enabled is not None:
            row.enabled = params.enabled
        if params.min_severity is not None:
            row.min_severity = params.min_severity
        if params.ioc_min_confidence is not None:
            row.ioc_min_confidence = params.ioc_min_confidence
        if params.send_iocs is not None:
            _set_send_iocs(row, params.send_iocs)
        if params.send_ai_findings is not None:
            row.send_ai_findings = params.send_ai_findings
        if params.config is not None:
            if params.config.type != row.type:
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_ENTITY, "Integration type cannot change"
                )
            row.config = encrypt_config(params.config, row.config)
        await record(self.session, self.role, "integration.update", "integration", row.id)
        await self.session.commit()
        await self.session.refresh(row)
        return to_read(row)

    async def delete(self, integration_id: uuid.UUID) -> None:
        row = await self._row(integration_id)
        await self.session.delete(row)
        await record(self.session, self.role, "integration.delete", "integration", integration_id)
        await self.session.commit()

    async def test(self, integration_id: uuid.UUID) -> IntegrationTestResult:
        # Imported lazily: engine-dev owns decoy.engine.notify.
        from decoy.engine.notify.dispatch import send_test

        row = await self._row(integration_id)
        t0 = time.perf_counter()
        result = await send_test(row)
        latency = int((time.perf_counter() - t0) * 1000)
        row.last_status = result.status
        row.last_status_at = datetime.now(UTC)
        row.last_error = result.error
        await self.session.commit()
        return IntegrationTestResult(
            status=result.status,
            detail=result.error
            or ("Delivered" if result.status is DeliveryStatus.SUCCESS else "Failed"),
            latency_ms=latency,
        )
