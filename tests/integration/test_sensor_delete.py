# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import uuid
from datetime import UTC, datetime

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole
from decoy.db.models import AuditLog, Event, Sensor
from decoy.sensors.service import SensorService
from tests.integration.conftest import make_event

pytestmark = pytest.mark.anyio


def _admin(workspace_id: uuid.UUID) -> Role:
    return Role(type=ActorType.USER, workspace_id=workspace_id, member_role=MemberRole.ADMIN)


async def test_deleting_a_sensor_keeps_its_events_and_revokes_it(
    db: AsyncSession, sensor: Sensor
) -> None:
    event = make_event(sensor, datetime.now(UTC))
    db.add(event)
    await db.commit()
    sensor_id, token_hash = sensor.id, sensor.hashed_token

    await SensorService(db, _admin(sensor.workspace_id)).delete(sensor_id)

    db.expunge_all()
    assert await db.scalar(select(Sensor).where(Sensor.hashed_token == token_hash)) is None
    kept = await db.scalar(select(Event).where(Event.id == event.id))
    assert kept is not None and kept.sensor_id is None
    audit = await db.scalar(select(AuditLog).where(AuditLog.action == "sensor.delete"))
    assert audit is not None and audit.target_id == sensor_id


async def test_other_workspaces_cannot_delete_a_sensor(db: AsyncSession, sensor: Sensor) -> None:
    with pytest.raises(HTTPException) as err:
        await SensorService(db, _admin(uuid.uuid4())).delete(sensor.id)
    assert err.value.status_code == 404
    assert await db.get(Sensor, sensor.id) is not None
