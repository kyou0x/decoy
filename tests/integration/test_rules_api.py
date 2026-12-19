# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole, RuleScope, Severity
from decoy.db.models import DetectionRule, Sensor
from decoy.engine.pipeline import sync_builtin_rules
from decoy.engine.rules.loader import effective_rules
from decoy.engine.types import FieldCondition, RuleDefinition, RuleException, RuleOp
from decoy.rules.schemas import RuleCreate, RuleUpdate
from decoy.rules.service import RuleService

pytestmark = pytest.mark.anyio

SCANNERS = RuleException(
    when=FieldCondition(field="src_ip", op=RuleOp.CIDR, value=["203.0.113.0/24"]),
    comment="authorized scanner",
)


@pytest.fixture
async def rules(db: AsyncSession, sensor: Sensor) -> RuleService:
    await sync_builtin_rules(db)
    role = Role(type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN)
    return RuleService(db, role)


async def _by_key(rules: RuleService, key: str):
    return next(r for r in await rules.list() if r.key == key)


def _custom(**kw: object) -> RuleCreate:
    values: dict[str, object] = {
        "key": "ws.long-user-agent",
        "name": "Very long user agent",
        "severity": Severity.LOW,
        "scope": RuleScope.EVENT,
        "definition": RuleDefinition(
            when=FieldCondition(field="user_agent", op=RuleOp.REGEX, value="^.{300,}$")
        ),
    }
    values.update(kw)
    return RuleCreate.model_validate(values)


async def test_builtin_override_lifecycle(rules: RuleService) -> None:
    builtin = await _by_key(rules, "api-docs-recon")
    assert builtin.origin == "builtin"

    updated = await rules.update(
        builtin.id, RuleUpdate(severity=Severity.LOW, exceptions=[SCANNERS])
    )
    assert (updated.origin, updated.severity, updated.exceptions) == (
        "override",
        Severity.LOW,
        [SCANNERS],
    )
    listed = await _by_key(rules, "api-docs-recon")
    assert listed.id == updated.id and listed.origin == "override"

    with pytest.raises(HTTPException) as err:
        await rules.update(builtin.id, RuleUpdate(name="renamed"))
    assert err.value.status_code == 422

    await rules.delete(updated.id)
    assert (await _by_key(rules, "api-docs-recon")).origin == "builtin"
    with pytest.raises(HTTPException) as err:
        await rules.delete(builtin.id)
    assert err.value.status_code == 409


async def test_custom_rule_create_update_delete(rules: RuleService, db: AsyncSession) -> None:
    created = await rules.create(_custom())
    assert created.origin == "custom" and created.enabled

    with pytest.raises(HTTPException) as err:
        await rules.create(_custom())
    assert err.value.status_code == 409
    with pytest.raises(HTTPException) as err:
        await rules.create(_custom(key="api-docs-recon"))
    assert err.value.status_code == 409

    renamed = await rules.update(created.id, RuleUpdate(name="Long UA", exceptions=[SCANNERS]))
    assert renamed.name == "Long UA" and renamed.exceptions == [SCANNERS]

    await rules.delete(created.id)
    assert all(r.key != created.key for r in await rules.list())


@pytest.mark.parametrize(
    "definition",
    [
        RuleDefinition(when=FieldCondition(field="user_agent", op=RuleOp.REGEX, value="(")),
        RuleDefinition(when=FieldCondition(field="src_ip", op=RuleOp.CIDR, value="nope")),
        RuleDefinition(when=FieldCondition(field="action", op=RuleOp.EXISTS), window="5 weeks"),
    ],
    ids=["regex", "cidr", "window"],
)
async def test_unsafe_definitions_are_rejected(
    rules: RuleService, definition: RuleDefinition
) -> None:
    with pytest.raises(HTTPException) as err:
        await rules.create(_custom(definition=definition))
    assert err.value.status_code == 422


async def test_engine_sees_overrides_and_custom_rules(rules: RuleService) -> None:
    builtin = await _by_key(rules, "api-docs-recon")
    expired = RuleException(when=SCANNERS.when, expires_at=datetime.now(UTC) - timedelta(days=1))
    await rules.update(builtin.id, RuleUpdate(exceptions=[SCANNERS, expired]))
    await rules.create(_custom())
    canary = await _by_key(rules, "canary-hit")
    await rules.update(canary.id, RuleUpdate(enabled=False))

    rows = (await rules.session.scalars(select(DetectionRule))).all()
    active = {r.spec.key: r for r in effective_rules(rows)}

    assert "canary-hit" not in active
    assert "ws.long-user-agent" in active
    assert active["api-docs-recon"].exceptions == (SCANNERS.when,)
