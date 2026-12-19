# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Detection rule routes."""

import uuid

from fastapi import APIRouter, status

from decoy.auth.dependencies import WorkspaceAdmin, WorkspaceRole
from decoy.db.engine import AsyncDBSession
from decoy.rules.schemas import RuleCreate, RuleRead, RuleUpdate
from decoy.rules.service import RuleService

router = APIRouter(prefix="/workspaces/{workspace_id}/rules", tags=["rules"])


@router.get("")
async def rules_list(role: WorkspaceRole, db: AsyncDBSession) -> list[RuleRead]:
    """Effective rules: built-ins merged with workspace overrides and custom rules (by key)."""
    return await RuleService(db, role).list()


@router.post("", status_code=status.HTTP_201_CREATED)
async def rules_create(role: WorkspaceAdmin, db: AsyncDBSession, params: RuleCreate) -> RuleRead:
    """Create a custom rule. Conditions are validated (size, regex, CIDR) before storing."""
    return await RuleService(db, role).create(params)


@router.patch("/{rule_id}")
async def rules_update(
    role: WorkspaceAdmin, db: AsyncDBSession, rule_id: uuid.UUID, params: RuleUpdate
) -> RuleRead:
    """Built-in rules accept `enabled`, `severity` and `exceptions`; custom rules any field.

    Exceptions never cover an event that presents a decoy or handed-off credential.
    """
    return await RuleService(db, role).update(rule_id, params)


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def rules_delete(role: WorkspaceAdmin, db: AsyncDBSession, rule_id: uuid.UUID) -> None:
    """Delete a custom rule, or a workspace override (the built-in applies again)."""
    await RuleService(db, role).delete(rule_id)
