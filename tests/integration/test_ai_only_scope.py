# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""`ai_only` alert scope: scanners stay silent, the first AI evidence alerts with the
session's earlier recon and backfills its IOCs, and noise retention removes silent
sessions only."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import ActorType, MemberRole, SessionStatus
from decoy.db.models import Alert, Event, Ioc, Sensor, Session
from decoy.engine.pipeline import EngineCaches, process_event
from decoy.engine.types import AlertScope
from decoy.known_actors.schemas import PrecisionSettingsUpdate
from decoy.known_actors.service import PrecisionSettingsService
from decoy.privacy.retention import purge_expired
from tests.integration.conftest import make_event
from tests.integration.test_known_actors import EngineRedis

pytestmark = pytest.mark.anyio

HOST = "api.tessivabank.com.br"


async def _send(
    db: AsyncSession, sensor: Sensor, redis: EngineRedis, at: datetime, path: str, *,
    ip: str, instruction: bool = False,
) -> Session:  # fmt: skip
    ev = make_event(
        sensor,
        at,
        user_agent="python-httpx/0.28.1",
        received_at=at,
        response_code=200,
        instruction_canary_hit=instruction,
        request={"http": {"method": "GET", "host": HOST, "path": path, "headers": {}}},
    )
    ev.src_ip = ip
    db.add(ev)
    await db.commit()
    result = await process_event(db, redis, ev.id, sensor.workspace_id, EngineCaches())  # type: ignore[arg-type]
    session = await db.get(Session, result.session_id)
    assert session is not None
    await db.refresh(session)
    return session


async def _count(db: AsyncSession, model: type, *where: ColumnElement[bool]) -> int:
    return int(await db.scalar(select(func.count()).select_from(model).where(*where)) or 0)


async def test_ai_only_alerts_on_evidence_and_purges_silent_sessions(
    db: AsyncSession, sensor: Sensor
) -> None:
    ws = sensor.workspace_id
    role = Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN)
    settings = await PrecisionSettingsService(db, role).update(
        PrecisionSettingsUpdate(alert_scope=AlertScope.AI_ONLY, noise_retention_hours=24)
    )
    assert settings.alert_scope is AlertScope.AI_ONLY
    redis = EngineRedis()
    t = datetime.now(UTC) - timedelta(days=3)

    # A scanner reading API docs: a session, but no alert and no IOC.
    scanner = await _send(db, sensor, redis, t, "/openapi.json", ip="198.51.100.7")
    assert await _count(db, Alert, Alert.session_id == scanner.id) == 0
    assert await _count(db, Ioc, Ioc.workspace_id == ws) == 0

    # An agent: recon first (silent), then it follows a planted instruction.
    agent_ip = "203.0.113.44"
    agent = await _send(db, sensor, redis, t, "/openapi.json", ip=agent_ip)
    assert await _count(db, Alert, Alert.session_id == agent.id) == 0
    agent = await _send(
        db, sensor, redis, t + timedelta(seconds=5), "/api/v1/customers", ip=agent_ip,
        instruction=True,
    )  # fmt: skip
    alerts = list(await db.scalars(select(Alert).where(Alert.session_id == agent.id)))
    keys = {a.rule_key for a in alerts}
    assert {"instruction-canary-followed", "api-docs-recon"} <= keys
    assert all("AI evidence: obeyed planted instructions (L1)" in a.summary for a in alerts)
    assert set(redis.alerts) == {a.id for a in alerts}
    # The evidence backfilled the IOCs of the agent's earlier events, not the scanner's.
    ips = set(await db.scalars(select(Ioc.value).where(Ioc.workspace_id == ws)))
    assert agent_ip in ips and "198.51.100.7" not in ips

    # Both sessions closed long ago: only the silent one is purged, with its events.
    for s in (scanner, agent):
        s.status = SessionStatus.CLOSED
    await db.commit()
    result = next(r for r in await purge_expired(db) if r.workspace_id == ws)
    assert result.counts.get("noise.sessions") == 1
    assert await _count(db, Session, Session.id == scanner.id) == 0
    assert await _count(db, Event, Event.session_id == scanner.id) == 0
    assert await _count(db, Session, Session.id == agent.id) == 1
