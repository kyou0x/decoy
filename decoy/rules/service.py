# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Detection rule service: built-ins (workspace_id NULL) merged with workspace rows.

A workspace row whose key matches a built-in is an override: it may change `enabled`,
`severity` and `exceptions`, never the definition. Any other workspace row is a custom rule.
"""

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import or_, select

from decoy.audit.service import record
from decoy.db.models import DetectionRule
from decoy.engine.rules.dsl import parse_window, validate_condition
from decoy.engine.types import RuleDefinition, RuleException
from decoy.rules.schemas import RuleCreate, RuleOrigin, RuleRead, RuleUpdate
from decoy.service import BaseWorkspaceService

_BUILTIN_EDITABLE = frozenset({"enabled", "severity", "exceptions"})


def _read(row: DetectionRule, origin: RuleOrigin) -> RuleRead:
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
        exceptions=[RuleException.model_validate(e) for e in row.exceptions or []],
        is_builtin=origin == "builtin",
        origin=origin,
    )


def _unprocessable(message: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, message)


def _validate_definition(definition: RuleDefinition) -> None:
    try:
        parse_window(definition.window)
        validate_condition(definition.when)
    except ValueError as exc:
        raise _unprocessable(f"definition: {exc}") from exc


def _validate_exceptions(exceptions: list[RuleException]) -> list[dict[str, Any]]:
    for i, exc in enumerate(exceptions):
        try:
            validate_condition(exc.when)
        except ValueError as err:
            raise _unprocessable(f"exceptions[{i}]: {err}") from err
    return [e.model_dump(mode="json", by_alias=True) for e in exceptions]


class RuleService(BaseWorkspaceService):
    service_name = "rules"

    async def _visible(self) -> list[DetectionRule]:
        return list(
            (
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
        )

    async def _builtin_keys(self) -> set[str]:
        return set(
            (
                await self.session.scalars(
                    select(DetectionRule.key).where(DetectionRule.workspace_id.is_(None))
                )
            ).all()
        )

    async def list(self) -> list[RuleRead]:
        rows = await self._visible()
        builtin_keys = {r.key for r in rows if r.workspace_id is None}
        merged: dict[str, DetectionRule] = {}
        for r in rows:  # a workspace row always wins over the built-in with its key
            if r.key not in merged or r.workspace_id is not None:
                merged[r.key] = r
        out: list[RuleRead] = []
        for r in merged.values():
            if r.workspace_id is None:
                origin: RuleOrigin = "builtin"
            else:
                origin = "override" if r.key in builtin_keys else "custom"
            out.append(_read(r, origin))
        return out

    async def create(self, params: RuleCreate) -> RuleRead:
        if params.key in await self._builtin_keys():
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                "Key belongs to a built-in rule; patch the built-in rule instead",
            )
        exists = await self.session.scalar(
            select(DetectionRule.id).where(
                DetectionRule.workspace_id == self.workspace_id, DetectionRule.key == params.key
            )
        )
        if exists is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "A rule with this key already exists")
        _validate_definition(params.definition)
        row = DetectionRule(
            workspace_id=self.workspace_id,
            key=params.key,
            name=params.name,
            description=params.description,
            severity=params.severity,
            enabled=params.enabled,
            scope=params.scope,
            techniques=list(params.techniques),
            definition=params.definition.model_dump(mode="json", by_alias=True),
            exceptions=_validate_exceptions(params.exceptions),
        )
        self.session.add(row)
        await self.session.flush()
        await record(self.session, self.role, "rule.create", "rule", row.id, meta={"key": row.key})
        await self.session.commit()
        await self.session.refresh(row)
        return _read(row, "custom")

    async def _get(self, rule_id: uuid.UUID) -> DetectionRule:
        row = await self.session.scalar(
            select(DetectionRule).where(
                DetectionRule.id == rule_id,
                or_(
                    DetectionRule.workspace_id.is_(None),
                    DetectionRule.workspace_id == self.workspace_id,
                ),
            )
        )
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Rule not found")
        return row

    async def update(self, rule_id: uuid.UUID, params: RuleUpdate) -> RuleRead:
        base = await self._get(rule_id)
        builtin_keys = await self._builtin_keys()
        is_builtin_key = base.key in builtin_keys
        changes = params.model_dump(exclude_unset=True)
        if is_builtin_key and (fields := set(changes) - _BUILTIN_EDITABLE):
            raise _unprocessable(
                f"built-in rules accept only {sorted(_BUILTIN_EDITABLE)}; got {sorted(fields)}"
            )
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
                    exceptions=[],
                )
                self.session.add(override)
            row = override
        if params.enabled is not None:
            row.enabled = params.enabled
        if params.severity is not None:
            row.severity = params.severity
        if params.exceptions is not None:
            row.exceptions = _validate_exceptions(params.exceptions)
        if params.name is not None:
            row.name = params.name
        if params.description is not None:
            row.description = params.description
        if params.techniques is not None:
            row.techniques = list(params.techniques)
        if params.definition is not None:
            _validate_definition(params.definition)
            row.definition = params.definition.model_dump(mode="json", by_alias=True)
        await self.session.flush()
        await record(
            self.session,
            self.role,
            "rule.update",
            "rule",
            row.id,
            meta={"key": row.key, "fields": sorted(changes)},
        )
        await self.session.commit()
        await self.session.refresh(row)
        return _read(row, "override" if is_builtin_key else "custom")

    async def delete(self, rule_id: uuid.UUID) -> None:
        """Delete a custom rule, or drop an override so the built-in applies again."""
        row = await self._get(rule_id)
        if row.workspace_id is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "Built-in rules cannot be deleted")
        await record(self.session, self.role, "rule.delete", "rule", row.id, meta={"key": row.key})
        await self.session.delete(row)
        await self.session.commit()
