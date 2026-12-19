# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Workspace API key routes."""

import uuid

from fastapi import APIRouter, status

from decoy.api_keys.schemas import ApiKeyCreate, ApiKeyCreated, ApiKeyRead
from decoy.api_keys.service import ApiKeyService
from decoy.auth.dependencies import WorkspaceAdmin
from decoy.db.engine import AsyncDBSession
from decoy.pagination import CursorPage, Pagination

router = APIRouter(prefix="/workspaces/{workspace_id}/api-keys", tags=["api_keys"])


@router.get("")
async def api_keys_list(
    role: WorkspaceAdmin, db: AsyncDBSession, page: Pagination
) -> CursorPage[ApiKeyRead]:
    return await ApiKeyService(db, role).list(page)


@router.post("", status_code=status.HTTP_201_CREATED)
async def api_keys_create(
    role: WorkspaceAdmin, db: AsyncDBSession, params: ApiKeyCreate
) -> ApiKeyCreated:
    """Create a key; the full key is returned once."""
    return await ApiKeyService(db, role).create(params)


@router.delete("/{api_key_id}", status_code=status.HTTP_204_NO_CONTENT)
async def api_keys_delete(role: WorkspaceAdmin, db: AsyncDBSession, api_key_id: uuid.UUID) -> None:
    """Revoke a key (sets `revoked_at`)."""
    await ApiKeyService(db, role).revoke(api_key_id)
