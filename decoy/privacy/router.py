# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Privacy routes: workspace settings and data subject erasure (docs/privacy.md)."""

from fastapi import APIRouter

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.privacy.schemas import ErasureRequest, ErasureResult
from decoy.privacy.service import PrivacyService
from decoy.privacy.types import PrivacySettings

router = APIRouter(prefix="/workspaces/{workspace_id}/privacy", tags=["privacy"])


@router.get("/settings")
async def privacy_settings_get(role: WorkspaceRole, db: AsyncDBSession) -> PrivacySettings:
    """Retention classes, internal networks, pseudonymization mode and legal hold."""
    return await PrivacyService(db, role).get_settings()


@router.put("/settings")
async def privacy_settings_put(
    role: WorkspaceAdmin, db: AsyncDBSession, params: PrivacySettings
) -> PrivacySettings:
    """Replace the settings (audited). A legal hold needs a reason."""
    return await PrivacyService(db, role).put_settings(params)


@router.post("/erasure/preview")
async def privacy_erasure_preview(
    role: WorkspaceAdmin, db: AsyncDBSession, params: ErasureRequest
) -> ErasureResult:
    """What erasing this identifier would delete. Changes nothing."""
    return await PrivacyService(db, role).erase(params, dry_run=True)


@router.post("/erasure")
async def privacy_erasure(
    role: WorkspaceAdmin, db: AsyncDBSession, params: ErasureRequest
) -> ErasureResult:
    """Erase one internal identifier (address or username) from this workspace: events,
    sessions, alerts and indicators. Irreversible; audited with the identifier's pseudonym.
    409 under a legal hold."""
    return await PrivacyService(db, role).erase(params, dry_run=False)
