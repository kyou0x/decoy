"""Detection rule routes."""

import uuid

from fastapi import APIRouter

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.rules.schemas import RuleRead, RuleUpdate
from decoy.rules.service import RuleService

router = APIRouter(prefix="/workspaces/{workspace_id}/rules", tags=["rules"])


@router.get("")
async def rules_list(role: WorkspaceRole, db: AsyncDBSession) -> list[RuleRead]:
    """Effective rules: built-ins merged with workspace overrides (by key)."""
    return await RuleService(db, role).list()


@router.patch("/{rule_id}")
async def rules_update(
    role: WorkspaceAdmin, db: AsyncDBSession, rule_id: uuid.UUID, params: RuleUpdate
) -> RuleRead:
    return await RuleService(db, role).update(rule_id, params)
