"""Lure settings routes."""

from fastapi import APIRouter

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.lures.schemas import LureSettingsRead, LureSettingsUpdate
from decoy.lures.service import LureSettingsService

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
