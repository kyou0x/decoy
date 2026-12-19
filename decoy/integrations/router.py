# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Integration routes."""

import uuid

from fastapi import APIRouter, status

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.integrations.schemas import (
    IntegrationCreate,
    IntegrationRead,
    IntegrationTestResult,
    IntegrationUpdate,
)
from decoy.integrations.service import IntegrationService

router = APIRouter(prefix="/workspaces/{workspace_id}/integrations", tags=["integrations"])


@router.get("")
async def integrations_list(role: WorkspaceRole, db: AsyncDBSession) -> list[IntegrationRead]:
    return await IntegrationService(db, role).list()


@router.post("", status_code=status.HTTP_201_CREATED)
async def integrations_create(
    role: WorkspaceAdmin, db: AsyncDBSession, params: IntegrationCreate
) -> IntegrationRead:
    return await IntegrationService(db, role).create(params)


@router.get("/{integration_id}")
async def integrations_get(
    role: WorkspaceRole, db: AsyncDBSession, integration_id: uuid.UUID
) -> IntegrationRead:
    return await IntegrationService(db, role).get(integration_id)


@router.patch("/{integration_id}")
async def integrations_update(
    role: WorkspaceAdmin, db: AsyncDBSession, integration_id: uuid.UUID, params: IntegrationUpdate
) -> IntegrationRead:
    return await IntegrationService(db, role).update(integration_id, params)


@router.delete("/{integration_id}", status_code=status.HTTP_204_NO_CONTENT)
async def integrations_delete(
    role: WorkspaceAdmin, db: AsyncDBSession, integration_id: uuid.UUID
) -> None:
    await IntegrationService(db, role).delete(integration_id)


@router.post("/{integration_id}/test")
async def integrations_test(
    role: WorkspaceAdmin, db: AsyncDBSession, integration_id: uuid.UUID
) -> IntegrationTestResult:
    """Send a synthetic alert through `decoy.engine.notify`."""
    return await IntegrationService(db, role).test(integration_id)
