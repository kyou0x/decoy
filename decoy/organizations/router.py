# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Organization routes."""

from fastapi import APIRouter, status

from decoy.auth.dependencies import CurrentUser
from decoy.db.engine import AsyncDBSession
from decoy.organizations.schemas import OrganizationCreate, OrganizationRead
from decoy.organizations.service import OrganizationService

router = APIRouter(prefix="/organizations", tags=["organizations"])


@router.get("")
async def organizations_list(user: CurrentUser, db: AsyncDBSession) -> list[OrganizationRead]:
    """Organizations the caller is a member of."""
    return await OrganizationService(db, user).list()


@router.post("", status_code=status.HTTP_201_CREATED)
async def organizations_create(
    user: CurrentUser, db: AsyncDBSession, params: OrganizationCreate
) -> OrganizationRead:
    """Create an organization; the caller becomes `owner`."""
    return await OrganizationService(db, user).create(params)
