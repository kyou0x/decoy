# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Threat map route."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.privacy.service import redact
from decoy.threat_map.schemas import ThreatMapRead
from decoy.threat_map.service import ThreatMapService

router = APIRouter(prefix="/workspaces/{workspace_id}/threat-map", tags=["threat-map"])


@router.get("")
async def threat_map_get(
    role: WorkspaceRole,
    db: AsyncDBSession,
    since: Annotated[
        datetime | None,
        Query(description="Events since (default 24 hours ago, at most 30 days ago)."),
    ] = None,
) -> ThreatMapRead:
    """Sessions and events of the window aggregated by source country (bounded lists)."""
    return await redact(db, role, await ThreatMapService(db, role).get(since))
