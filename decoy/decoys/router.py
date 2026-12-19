# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Decoy routes and the decoy type catalog."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status

from decoy.auth.dependencies import CurrentUser, WorkspaceEditor, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.db.enums import DecoyCategory, DecoyStatus, DecoyType
from decoy.decoys.catalog import list_types
from decoy.decoys.schemas import DecoyCreate, DecoyRead, DecoyUpdate, DecoyWithSecret
from decoy.decoys.service import DecoyService
from decoy.decoys.types import DecoyArtifact, DecoyTypeInfo
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/decoys", tags=["decoys"])
catalog_router = APIRouter(prefix="/decoy-types", tags=["decoy_types"])


@catalog_router.get("")
async def decoy_types_list(user: CurrentUser) -> list[DecoyTypeInfo]:
    """Catalog of decoy types with each config model's JSON Schema."""
    return list_types()


@router.get("")
async def decoys_list(
    role: WorkspaceRole,
    db: AsyncDBSession,
    page: Pagination,
    type: Annotated[DecoyType | None, Query()] = None,
    category: Annotated[DecoyCategory | None, Query()] = None,
    status: Annotated[DecoyStatus | None, Query()] = None,
    q: Annotated[str | None, Query(description="Case-insensitive name/placement search.")] = None,
) -> CursorPage[DecoyRead]:
    return await DecoyService(db, role).list(page, type, category, status, q)


@router.post("", status_code=status.HTTP_201_CREATED)
async def decoys_create(
    role: WorkspaceEditor, db: AsyncDBSession, params: DecoyCreate
) -> DecoyWithSecret:
    """Create a decoy; generates material. Secrets are returned in this response."""
    return await DecoyService(db, role).create(params)


@router.get("/{decoy_id}")
async def decoys_get(role: WorkspaceRole, db: AsyncDBSession, decoy_id: uuid.UUID) -> DecoyRead:
    return await DecoyService(db, role).get(decoy_id)


@router.patch("/{decoy_id}")
async def decoys_update(
    role: WorkspaceEditor, db: AsyncDBSession, decoy_id: uuid.UUID, params: DecoyUpdate
) -> DecoyRead:
    """Update fields, enable/disable (`status`), or archive (`status=archived`)."""
    return await DecoyService(db, role).update(decoy_id, params)


@router.post("/{decoy_id}/rotate")
async def decoys_rotate(
    role: WorkspaceEditor, db: AsyncDBSession, decoy_id: uuid.UUID
) -> DecoyWithSecret:
    """Regenerate secret material (canary_id is kept)."""
    return await DecoyService(db, role).rotate(decoy_id)


@router.get("/{decoy_id}/artifact")
async def decoys_get_artifact(
    role: WorkspaceEditor, db: AsyncDBSession, decoy_id: uuid.UUID
) -> DecoyArtifact:
    """Deploy snippet / files, including secret material."""
    return await DecoyService(db, role).artifact(decoy_id)
