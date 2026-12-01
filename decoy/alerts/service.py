"""Alert service."""

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import select

from decoy.alerts.schemas import AlertRead, AlertUpdate
from decoy.audit.service import record
from decoy.db.enums import AlertStatus, Severity
from decoy.db.models import Alert
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService


class AlertService(BaseWorkspaceService):
    service_name = "alerts"

    async def list(
        self,
        params: CursorParams,
        statuses: list[AlertStatus] | None,
        severities: list[Severity] | None,
        session_id: uuid.UUID | None,
        decoy_id: uuid.UUID | None,
    ) -> CursorPage[AlertRead]:
        stmt = select(Alert).where(Alert.workspace_id == self.workspace_id)
        if statuses:
            stmt = stmt.where(Alert.status.in_(statuses))
        if severities:
            stmt = stmt.where(Alert.severity.in_(severities))
        if session_id:
            stmt = stmt.where(Alert.session_id == session_id)
        if decoy_id:
            stmt = stmt.where(Alert.decoy_id == decoy_id)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=Alert.created_at, id_col=Alert.id, params=params
        )
        return CursorPage(items=[AlertRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def _row(self, alert_id: uuid.UUID) -> Alert:
        row = await self.session.scalar(
            select(Alert).where(Alert.id == alert_id, Alert.workspace_id == self.workspace_id)
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Alert not found")
        return row

    async def get(self, alert_id: uuid.UUID) -> AlertRead:
        return AlertRead.model_validate(await self._row(alert_id))

    async def update(self, alert_id: uuid.UUID, params: AlertUpdate) -> AlertRead:
        row = await self._row(alert_id)
        now = datetime.now(UTC)
        row.status = params.status
        if params.status is AlertStatus.ACKNOWLEDGED:
            row.acknowledged_by = self.role.user_id
            row.acknowledged_at = now
            row.resolved_at = None
        elif params.status in (AlertStatus.RESOLVED, AlertStatus.FALSE_POSITIVE):
            if row.acknowledged_at is None:
                row.acknowledged_by = self.role.user_id
                row.acknowledged_at = now
            row.resolved_at = now
        else:  # reopened
            row.resolved_at = None
        await record(
            self.session, self.role, "alert.update", "alert", row.id,
            meta={"status": params.status.value},
        )  # fmt: skip
        await self.session.commit()
        await self.session.refresh(row)
        return AlertRead.model_validate(row)
