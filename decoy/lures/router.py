# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lure settings routes."""

from fastapi import APIRouter

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.lures.schemas import LureSettingsRead, LureSettingsUpdate, LureVariantStatsRead
from decoy.lures.service import LureSettingsService, LureVariantStatsService

router = APIRouter(prefix="/workspaces/{workspace_id}/lure-settings", tags=["lures"])


@router.get("")
async def lure_settings_get(role: WorkspaceRole, db: AsyncDBSession) -> LureSettingsRead:
    """Workspace lure settings, effective values and the env floor."""
    return await LureSettingsService(db, role).get()


@router.put("")
async def lure_settings_update(
    role: WorkspaceAdmin, db: AsyncDBSession, params: LureSettingsUpdate
) -> LureSettingsRead:
    """Replace the workspace lure settings. Bumps every sensor's `config_version`."""
    return await LureSettingsService(db, role).update(params)


@router.get("/variant-stats")
async def lure_variant_stats(role: WorkspaceRole, db: AsyncDBSession) -> LureVariantStatsRead:
    """Per (layer, channel) variant performance over the stats window and the variant the
    bandit serves (null = seeded per decoy)."""
    return await LureVariantStatsService(db, role).get()
