"""Detection rule service: built-ins (workspace_id NULL) merged with workspace overrides."""

import uuid

from fastapi import HTTPException, status
from sqlalchemy import or_, select

from decoy.audit.service import record
from decoy.db.models import DetectionRule
from decoy.engine.types import RuleDefinition
from decoy.rules.schemas import RuleRead, RuleUpdate
from decoy.service import BaseWorkspaceService


def _read(row: DetectionRule, *, is_builtin: bool) -> RuleRead:
    return RuleRead(
        id=row.id,
        created_at=row.created_at,
        updated_at=row.updated_at,
        workspace_id=row.workspace_id,
        key=row.key,
        name=row.name,
        description=row.description,
        severity=row.severity,
        enabled=row.enabled,
        scope=row.scope,
        techniques=row.techniques,
        definition=RuleDefinition.model_validate(row.definition),
        is_builtin=is_builtin,
    )


class RuleService(BaseWorkspaceService):
    service_name = "rules"

    async def list(self) -> list[RuleRead]:
        rows = (
            await self.session.scalars(
                select(DetectionRule)
                .where(
                    or_(
                        DetectionRule.workspace_id.is_(None),
                        DetectionRule.workspace_id == self.workspace_id,
                    )
                )
                .order_by(DetectionRule.key)
            )
        ).all()
        merged: dict[str, DetectionRule] = {}
        for r in rows:  # builtin first is not guaranteed: workspace row always wins
            if r.key not in merged or r.workspace_id is not None:
                merged[r.key] = r
        return [_read(r, is_builtin=r.workspace_id is None) for r in merged.values()]

    async def update(self, rule_id: uuid.UUID, params: RuleUpdate) -> RuleRead:
        base = await self.session.scalar(
            select(DetectionRule).where(
                DetectionRule.id == rule_id,
                or_(
                    DetectionRule.workspace_id.is_(None),
                    DetectionRule.workspace_id == self.workspace_id,
                ),
            )
        )
        if base is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
        row = base
        if base.workspace_id is None:
            override = await self.session.scalar(
                select(DetectionRule).where(
                    DetectionRule.workspace_id == self.workspace_id, DetectionRule.key == base.key
                )
            )
            if override is None:
                override = DetectionRule(
                    workspace_id=self.workspace_id,
                    key=base.key,
                    name=base.name,
                    description=base.description,
                    severity=base.severity,
                    enabled=base.enabled,
                    scope=base.scope,
                    techniques=list(base.techniques),
                    definition=base.definition,
                )
                self.session.add(override)
            row = override
        if params.enabled is not None:
            row.enabled = params.enabled
        if params.severity is not None:
            row.severity = params.severity
        await self.session.flush()
        await record(self.session, self.role, "rule.update", "rule", row.id, meta={"key": row.key})
        await self.session.commit()
        await self.session.refresh(row)
        return _read(row, is_builtin=False)
