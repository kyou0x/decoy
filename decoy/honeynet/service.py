# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet read service plus the manual stop request."""

import uuid
from datetime import UTC, datetime

from fastapi import HTTPException, status
from sqlalchemy import String, func, select, type_coerce
from sqlalchemy.dialects.postgresql import ARRAY as PG_ARRAY

from decoy.audit.service import record
from decoy.db.enums import HoneynetCellStatus, HoneynetStopReason
from decoy.db.models import HoneynetCell
from decoy.honeynet.controller import LIVE
from decoy.honeynet.preflight import evaluate_gate, latest_preflight
from decoy.honeynet.schemas import (
    HoneynetAttribution,
    HoneynetCellRead,
    HoneynetPreflightRead,
    HoneynetStatus,
)
from decoy.honeynet.settings import HoneynetSettings
from decoy.pagination import CursorPage, CursorParams
from decoy.paging import paginate
from decoy.service import BaseWorkspaceService

ATTRIBUTION_MAX = 50


class HoneynetService(BaseWorkspaceService):
    service_name = "honeynet"

    async def status(self, settings: HoneynetSettings) -> HoneynetStatus:
        row = await latest_preflight(self.session)
        gate = evaluate_gate(row, settings, datetime.now(UTC))
        live = await self.session.scalar(
            select(func.count())
            .select_from(HoneynetCell)
            .where(HoneynetCell.workspace_id == self.workspace_id, HoneynetCell.status.in_(LIVE))
        )
        return HoneynetStatus(
            enabled=settings.enabled,
            cells_allowed=settings.enabled and gate.ok,
            gate_reason=gate.reason if settings.enabled else "honeynet disabled",
            config_hash=settings.config_hash(),
            preflight=HoneynetPreflightRead.model_validate(row) if row else None,
            runtime=settings.runtime,
            max_cells=settings.max_cells,
            live_cells=live or 0,
            cell_ttl_s=settings.cell_ttl_s,
            idle_s=settings.idle_s,
            trigger_malicious=settings.trigger_malicious,
            trigger_on_l3_use=settings.trigger_on_l3_use,
            egress_proxy=bool(settings.egress_proxy_url),
        )

    async def list_cells(
        self, params: CursorParams, *, st: HoneynetCellStatus | None = None
    ) -> CursorPage[HoneynetCellRead]:
        stmt = select(HoneynetCell).where(HoneynetCell.workspace_id == self.workspace_id)
        if st is not None:
            stmt = stmt.where(HoneynetCell.status == st)
        rows, nxt = await paginate(
            self.session, stmt, ts_col=HoneynetCell.created_at, id_col=HoneynetCell.id,
            params=params,
        )  # fmt: skip
        return CursorPage(items=[HoneynetCellRead.model_validate(r) for r in rows], next_cursor=nxt)

    async def _get(self, cell_id: uuid.UUID) -> HoneynetCell:
        row = await self.session.scalar(
            select(HoneynetCell).where(
                HoneynetCell.id == cell_id, HoneynetCell.workspace_id == self.workspace_id
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Cell not found")
        return row

    async def get_cell(self, cell_id: uuid.UUID) -> HoneynetCellRead:
        return HoneynetCellRead.model_validate(await self._get(cell_id))

    async def request_stop(self, cell_id: uuid.UUID) -> HoneynetCellRead:
        """Expire a live cell now: sensors stop routing at their next config pull and the
        controller removes its containers at the next sweep."""
        cell = await self._get(cell_id)
        if cell.status not in LIVE:
            raise HTTPException(status.HTTP_409_CONFLICT, "Cell is not running")
        cell.expires_at = datetime.now(UTC)
        cell.stop_reason = HoneynetStopReason.MANUAL.value
        await record(self.session, self.role, "honeynet_cell.stop", "honeynet_cell", cell.id,
                     meta={"cell_key": cell.cell_key})  # fmt: skip
        await self.session.commit()
        await self.session.refresh(cell)  # server-side `updated_at`
        return HoneynetCellRead.model_validate(cell)

    async def attribution(self, value: str) -> list[HoneynetAttribution]:
        """Cells whose planted data contains `value` exactly (watermark, canary id, row
        reference, honeytoken access key id, synthetic username)."""
        rows = await self.session.scalars(
            select(HoneynetCell)
            .where(
                HoneynetCell.workspace_id == self.workspace_id,
                # `@>` so the GIN index on markers serves the lookup.
                type_coerce(HoneynetCell.markers, PG_ARRAY(String)).contains([value.strip()]),
            )
            .order_by(HoneynetCell.created_at.desc(), HoneynetCell.id.desc())
            .limit(ATTRIBUTION_MAX)
        )
        return [
            HoneynetAttribution(
                cell_id=c.id, cell_key=c.cell_key, session_id=c.session_id,
                src_ips=list(c.src_ips), watermark=c.watermark, created_at=c.created_at,
            )
            for c in rows
        ]  # fmt: skip
