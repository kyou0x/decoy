# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Per-source routes of running cells, pushed to sensors in `GET /ingest/v1/config`."""

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import HoneynetCellStatus
from decoy.db.models import HoneynetCell
from decoy.honeynet.cell import NAME_PREFIX, http_upstream, ssh_upstream
from decoy.ingest.schemas import HoneynetRoute


def route_of(cell: HoneynetCell) -> HoneynetRoute:
    return HoneynetRoute(
        cell_id=cell.id,
        src_ips=list(cell.src_ips),
        http_upstream=http_upstream(cell.cell_key),
        ssh_upstream=ssh_upstream(cell.cell_key),
        container_prefix=f"{NAME_PREFIX}{cell.cell_key}-",
        containers={str(k): str(v) for k, v in sorted((cell.containers or {}).items())},
        expires_at=cell.expires_at,
    )


async def honeynet_routes(
    db: AsyncSession, workspace_id: uuid.UUID, now: datetime | None = None
) -> list[HoneynetRoute]:
    """Running, unexpired cells of the workspace (oldest first, so a source in two cells is
    routed to the first one deterministically)."""
    now = now or datetime.now(UTC)
    rows = await db.scalars(
        select(HoneynetCell)
        .where(
            HoneynetCell.workspace_id == workspace_id,
            HoneynetCell.status == HoneynetCellStatus.RUNNING,
            HoneynetCell.expires_at > now,
        )
        .order_by(HoneynetCell.created_at, HoneynetCell.id)
    )
    return [route_of(c) for c in rows]
