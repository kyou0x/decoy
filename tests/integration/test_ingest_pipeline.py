# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.db.enums import EventAction, Protocol
from decoy.db.models import Sensor
from decoy.engine.pipeline import redeliver_unprocessed
from decoy.ingest.schemas import EventBatch, EventIn, EventSource
from decoy.ingest.service import ingest_events
from decoy.streams import EventStreamMessage, event_partition
from tests.integration.conftest import FakeRedis, make_event

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)


async def test_ingest_retry_is_deduplicated(
    db: AsyncSession, sensor: Sensor, fake_redis: FakeRedis
) -> None:
    ev = EventIn(
        event_id=uuid.uuid4(),
        occurred_at=NOW,
        sensor_id=sensor.id,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src=EventSource(ip="203.0.113.10"),
    )
    batch = EventBatch(events=[ev])

    first = await ingest_events(db, sensor, batch)
    retry = await ingest_events(db, sensor, batch)

    assert (first.accepted, first.duplicates) == (1, 0)
    assert (retry.accepted, retry.duplicates) == (0, 1)
    assert len(fake_redis.published) == 1
    msg = EventStreamMessage.from_fields(fake_redis.published[0])
    assert msg.partition == event_partition(sensor.workspace_id, "203.0.113.10")


async def test_redelivery_publishes_only_stale_unprocessed_events(
    db: AsyncSession, sensor: Sensor
) -> None:
    stale = make_event(sensor, NOW, received_at=NOW - timedelta(minutes=10))
    fresh = make_event(sensor, NOW, received_at=NOW)
    expired = make_event(sensor, NOW, received_at=NOW - timedelta(days=3))
    db.add_all([stale, fresh, expired])
    await db.commit()
    redis = FakeRedis()

    n = await redeliver_unprocessed(db, redis, now=NOW)  # type: ignore[arg-type]

    assert n == 1
    msg = EventStreamMessage.from_fields(redis.published[0])
    assert msg.event_id == stale.id
    assert msg.partition == event_partition(sensor.workspace_id, stale.src_ip)
