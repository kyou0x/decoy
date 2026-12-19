# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace attack graph route."""

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Query

from decoy.auth.dependencies import WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.engine.types import GraphPayload
from decoy.graph.service import GraphService
from decoy.privacy.service import redact

router = APIRouter(prefix="/workspaces/{workspace_id}/graph", tags=["graph"])


@router.get("")
async def graph_get(
    role: WorkspaceRole,
    db: AsyncDBSession,
    since: Annotated[
        datetime | None, Query(description="Only sessions seen since; default 7 days.")
    ] = None,
) -> GraphPayload:
    return await redact(db, role, await GraphService(db, role).workspace_graph(since))
