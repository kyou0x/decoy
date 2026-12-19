# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
import uuid
from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from decoy.db.models import Sensor
from decoy.db.partitions import create_month_partition, maintain_event_partitions, partition_name
from tests.integration.conftest import make_event, migrate

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)


def _month(dt: datetime) -> date:
    return dt.date().replace(day=1)


async def _partition_of(db: AsyncSession, event_id: uuid.UUID) -> str:
    return (
        await db.execute(
            text("SELECT tableoid::regclass::text FROM events WHERE id = :id"), {"id": event_id}
        )
    ).scalar_one()


async def test_migration_keeps_rows_and_round_trips(empty_db_url: str) -> None:
    migrate(empty_db_url, "upgrade", "0003")
    engine = create_async_engine(empty_db_url)
    ws, sensor_id = uuid.uuid4(), uuid.uuid4()
    times = {
        "past": NOW - timedelta(days=70),
        "now": NOW,
        "far_future": datetime(2100, 1, 1, tzinfo=UTC),
    }
    ids = {k: uuid.uuid4() for k in times}
    async with engine.begin() as conn:
        org = uuid.uuid4()
        await conn.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:id, 'o', :slug)"),
            {"id": org, "slug": org.hex[:8]},
        )
        await conn.execute(
            text(
                "INSERT INTO workspaces (id, organization_id, name, slug) "
                "VALUES (:id, :org, 'w', 'w')"
            ),
            {"id": ws, "org": org},
        )
        await conn.execute(
            text(
                "INSERT INTO sensors (id, workspace_id, name, kind, hashed_token) "
                "VALUES (:id, :ws, 's', 'trap', :tok)"
            ),
            {"id": sensor_id, "ws": ws, "tok": sensor_id.hex},
        )
        for key, ts in times.items():
            await conn.execute(
                text(
                    "INSERT INTO events (id, workspace_id, sensor_id, occurred_at, protocol, "
                    "action, src_ip) VALUES (:id, :ws, :s, :ts, 'http', 'http.request', "
                    "'203.0.113.10')"
                ),
                {"id": ids[key], "ws": ws, "s": sensor_id, "ts": ts},
            )
    await engine.dispose()

    migrate(empty_db_url, "upgrade", "head")
    engine = create_async_engine(empty_db_url)
    async with engine.connect() as conn:
        kind = (
            await conn.execute(text("SELECT relkind::text FROM pg_class WHERE relname = 'events'"))
        ).scalar_one()
        assert kind == "p"
        placed = dict(
            (await conn.execute(text("SELECT id, tableoid::regclass::text FROM events"))).all()
        )
    await engine.dispose()
    assert placed == {
        ids["past"]: partition_name(_month(times["past"])),
        ids["now"]: partition_name(_month(NOW)),
        ids["far_future"]: "events_default",
    }

    migrate(empty_db_url, "downgrade", "0003")
    engine = create_async_engine(empty_db_url)
    async with engine.connect() as conn:
        kind = (
            await conn.execute(text("SELECT relkind::text FROM pg_class WHERE relname = 'events'"))
        ).scalar_one()
        count = (await conn.execute(text("SELECT count(*) FROM events"))).scalar_one()
    await engine.dispose()
    assert (kind, count) == ("r", 3)
    migrate(empty_db_url, "upgrade", "head")


async def test_maintenance_creates_future_months_and_moves_default_rows(
    db: AsyncSession, sensor: Sensor
) -> None:
    later = NOW + timedelta(days=150)  # beyond the months the migration created
    event = make_event(sensor, later)
    db.add(event)
    await db.commit()
    assert await _partition_of(db, event.id) == "events_default"

    result = await maintain_event_partitions(db, now=later)

    assert partition_name(_month(later)) in result.created
    assert await _partition_of(db, event.id) == partition_name(_month(later))
    again = await maintain_event_partitions(db, now=later)
    assert again.created == [] and again.dropped == []


async def test_retention_drops_expired_months_and_old_default_rows(
    db: AsyncSession, sensor: Sensor
) -> None:
    old, ancient, recent = NOW - timedelta(days=400), datetime(2001, 1, 1, tzinfo=UTC), NOW
    old_ev, ancient_ev, recent_ev = (make_event(sensor, t) for t in (old, ancient, recent))
    db.add_all([old_ev, ancient_ev, recent_ev])
    await db.commit()
    await create_month_partition(db, _month(old))
    await db.commit()
    assert await _partition_of(db, old_ev.id) == partition_name(_month(old))

    result = await maintain_event_partitions(db, retention_days=365)

    assert result.dropped == [partition_name(_month(old))]
    assert result.deleted_default_rows == 1
    remaining = set((await db.execute(text("SELECT id FROM events"))).scalars())
    assert remaining == {recent_ev.id}
