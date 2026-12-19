# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Agent fingerprint routes (read-only)."""

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.agents.schemas import AgentFingerprintDetail, AgentFingerprintRead
from decoy.agents.service import AgentService
from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import LureLayer
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/agents", tags=["agents"])


@router.get("")
async def agents_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    since: Annotated[
        datetime | None, Query(description="Only agents with `last_seen_at >= since`.")
    ] = None,
    min_layer: Annotated[
        LureLayer | None, Query(description="Only agents whose highest obeyed layer is >= this.")
    ] = None,
) -> CursorPage[AgentFingerprintRead]:
    """Agent fingerprints, `last_seen_at` desc (cursor on `last_seen_at`)."""
    return await AgentService(db, role).list(page, since=since, min_layer=min_layer)


@router.get("/{agent_id}")
async def agents_get(
    role: WorkspaceRole, db: AsyncDBSession, agent_id: uuid.UUID
) -> AgentFingerprintDetail:
    """One fingerprint with its sessions, IOCs and disclosures."""
    return await AgentService(db, role).get(agent_id)
