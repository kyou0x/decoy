# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace and member routes."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.auth.dependencies import CurrentUser, WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.workspaces.schemas import MemberCreate, MemberRead, WorkspaceCreate, WorkspaceRead
from decoy.workspaces.service import MemberService, WorkspaceService

router = APIRouter(prefix="/workspaces", tags=["workspaces"])


@router.get("")
async def workspaces_list(
    user: CurrentUser,
    db: AsyncDBSession,
    organization_id: Annotated[uuid.UUID | None, Query()] = None,
) -> list[WorkspaceRead]:
    """Workspaces the caller can access, optionally filtered by organization."""
    return await WorkspaceService(db, user).list(organization_id)


@router.post("", status_code=status.HTTP_201_CREATED)
async def workspaces_create(
    user: CurrentUser, db: AsyncDBSession, params: WorkspaceCreate
) -> WorkspaceRead:
    """Create a workspace in an organization where the caller is owner/admin."""
    return await WorkspaceService(db, user).create(params)


@router.get("/{workspace_id}")
async def workspaces_get(role: WorkspaceRole, db: AsyncDBSession) -> WorkspaceRead:
    return await MemberService(db, role).workspace()


@router.get("/{workspace_id}/members", tags=["members"])
async def members_list(role: WorkspaceRole, db: AsyncDBSession) -> list[MemberRead]:
    """Members of the workspace's organization."""
    return await MemberService(db, role).list()


@router.post("/{workspace_id}/members", status_code=status.HTTP_201_CREATED, tags=["members"])
async def members_create(
    role: WorkspaceAdmin, db: AsyncDBSession, params: MemberCreate
) -> MemberRead:
    return await MemberService(db, role).add(params)


@router.delete(
    "/{workspace_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["members"]
)
async def members_delete(role: WorkspaceAdmin, db: AsyncDBSession, user_id: uuid.UUID) -> None:
    await MemberService(db, role).remove(user_id)
