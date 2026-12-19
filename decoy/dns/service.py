# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS canary settings service (see docs/dns.md)."""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.audit.service import record
from decoy.db.models import Workspace
from decoy.dns.types import DnsSettings
from decoy.service import BaseWorkspaceService


async def workspace_zone(db: AsyncSession, workspace_id: uuid.UUID) -> str:
    """The workspace's decoy zone ("" = DNS canaries off)."""
    zone = await db.scalar(select(Workspace.dns_zone).where(Workspace.id == workspace_id))
    return zone or ""


class DnsSettingsService(BaseWorkspaceService):
    service_name = "dns_settings"

    async def get(self) -> DnsSettings:
        return DnsSettings(zone=await workspace_zone(self.session, self.workspace_id))

    async def put(self, params: DnsSettings) -> DnsSettings:
        ws = await self.session.get(Workspace, self.workspace_id)
        if ws is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Workspace not found")
        previous = ws.dns_zone
        ws.dns_zone = params.zone
        await record(
            self.session, self.role, "dns_settings.update", "workspace", ws.id,
            meta={"zone": params.zone, "previous": previous},
        )  # fmt: skip
        await self.session.commit()
        return params
