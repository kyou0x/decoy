# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Database integration tests: run against a real Postgres.

Set `DECOY__TEST_DB_URI` to a database the user may connect to (and run `CREATE DATABASE`
from), for example `postgresql+asyncpg://decoy:decoy@localhost:5432/decoy`. Each fixture
creates a throwaway database next to it and drops it afterwards. Without the variable the
suite is not collected.
"""

import os
import subprocess
import sys
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from decoy.db.enums import EventAction, Protocol, SensorKind
from decoy.db.models import Event, Organization, Sensor, Workspace

ADMIN_URI = os.environ.get("DECOY__TEST_DB_URI", "")
ROOT = Path(__file__).resolve().parents[2]

if not ADMIN_URI:
    collect_ignore_glob = ["test_*.py"]


async def _admin(sql: str) -> None:
    engine = create_async_engine(ADMIN_URI, isolation_level="AUTOCOMMIT")
    try:
        async with engine.connect() as conn:
            await conn.execute(text(sql))
    finally:
        await engine.dispose()


def migrate(url: str, command: str, revision: str) -> None:
    """Run `alembic <command> <revision>` against `url` in a subprocess (alembic's env
    starts its own event loop and reads the URL from the environment at import)."""
    env = {**os.environ, "DECOY__DB_URI": url}
    subprocess.run(  # noqa: S603 (fixed argv, test-only)
        [sys.executable, "-m", "alembic", command, revision],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )


@pytest.fixture
async def empty_db_url() -> AsyncIterator[str]:
    """URL of a new, empty database (no migrations applied)."""
    name = f"decoy_test_{uuid.uuid4().hex[:12]}"
    await _admin(f'CREATE DATABASE "{name}"')
    try:
        yield make_url(ADMIN_URI).set(database=name).render_as_string(hide_password=False)
    finally:
        await _admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


@pytest.fixture
async def db_url(empty_db_url: str) -> str:
    """URL of a new database migrated to head."""
    migrate(empty_db_url, "upgrade", "head")
    return empty_db_url


@pytest.fixture
async def db(db_url: str) -> AsyncIterator[AsyncSession]:
    engine = create_async_engine(db_url)
    try:
        async with async_sessionmaker(engine, expire_on_commit=False)() as session:
            yield session
    finally:
        await engine.dispose()


@pytest.fixture
async def sensor(db: AsyncSession) -> Sensor:
    org = Organization(name="Example", slug=f"example-{uuid.uuid4().hex[:6]}")
    db.add(org)
    await db.flush()
    ws = Workspace(organization_id=org.id, name="Prod", slug="prod")
    db.add(ws)
    await db.flush()
    s = Sensor(
        workspace_id=ws.id, name="trap-1", kind=SensorKind.TRAP, hashed_token=uuid.uuid4().hex
    )
    db.add(s)
    await db.commit()
    return s


def make_event(sensor: Sensor, occurred_at: datetime, **kw: Any) -> Event:
    return Event(
        id=uuid.uuid4(),
        workspace_id=sensor.workspace_id,
        sensor_id=sensor.id,
        occurred_at=occurred_at,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src_ip="203.0.113.10",
        **kw,
    )


class FakePipe:
    def __init__(self, sink: list[dict[str, Any]]) -> None:
        self.sink = sink

    def xadd(self, _stream: str, fields: dict[str, Any], **_: Any) -> None:
        self.sink.append(fields)

    async def execute(self) -> None:
        return None


class FakeRedis:
    """Records XADD fields published through a pipeline."""

    def __init__(self) -> None:
        self.published: list[dict[str, Any]] = []

    def pipeline(self) -> FakePipe:
        return FakePipe(self.published)


@pytest.fixture
def fake_redis(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeRedis]:
    redis = FakeRedis()
    monkeypatch.setattr("decoy.ingest.service.get_redis", lambda: redis)
    yield redis
