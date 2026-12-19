# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Connector runner on Postgres with mocked services: lookups, planning, approval, quota."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import crypto
from decoy.auth.types import Role
from decoy.connectors import runner
from decoy.connectors.schemas import ConnectorActionDecision, ConnectorCreate
from decoy.connectors.service import ConnectorService
from decoy.db.enums import (
    ActionMode,
    ActorPolicy,
    ActorType,
    AlertSource,
    ConnectorActionStatus,
    IocType,
    MemberRole,
    Severity,
)
from decoy.db.models import (
    Alert,
    ConnectorAction,
    ConnectorInstance,
    Ioc,
    KnownActor,
    Sensor,
    Session,
)
from decoy.feeds import service as feeds
from decoy.feeds.types import Allowlist
from decoy.iocs.service import IocFilter, IocService
from decoy.pagination import CursorParams

pytestmark = pytest.mark.anyio

ATTACKER = "203.0.113.5"


@pytest.fixture(autouse=True)
def setup(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[httpx.Request]]:
    monkeypatch.setenv("DECOY__ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]
    # RFC 5737 fixtures stand in for attackers: lift the non-routable protection.
    monkeypatch.setattr(runner, "routable", lambda _v: True)
    original = feeds.workspace_allowlist

    async def _allow(db: AsyncSession, ws: object, settings: object = None) -> Allowlist:
        a = await original(db, ws, settings)  # type: ignore[arg-type]
        return Allowlist(a.networks, a.domains, protect_non_global=False)

    monkeypatch.setattr(feeds, "workspace_allowlist", _allow)
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if req.url.host == "api.greynoise.io":
            return httpx.Response(200, json={"noise": True, "classification": "malicious"})
        if req.url.path.endswith("/check"):
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 90}})
        return httpx.Response(200, json={"data": {"abuseConfidenceScore": 95}})

    monkeypatch.setattr(
        runner,
        "http_client",
        lambda verify=True: httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )
    yield calls
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]


async def _incident(db: AsyncSession, sensor: Sensor, ip: str, at: datetime, **kw: object) -> Alert:
    session = Session(
        workspace_id=sensor.workspace_id,
        actor_key=f"ip:{ip}",
        first_seen_at=at,
        last_seen_at=at,
        src_ips=[ip],
        techniques=[{"technique_id": "T1110"}],
        **kw,
    )
    db.add(session)
    await db.flush()
    alert = Alert(
        workspace_id=sensor.workspace_id,
        session_id=session.id,
        rule_key="decoy-credential-used",
        source=AlertSource.RULE,
        dedup_key=f"{session.id}:x",
        title="Decoy credential used",
        severity=Severity.HIGH,
        techniques=["T1078"],
        created_at=at,
    )
    db.add(alert)
    await db.commit()
    return alert


async def test_lookup_plan_approve_execute(
    db: AsyncSession, sensor: Sensor, setup: list[httpx.Request]
) -> None:
    ws = sensor.workspace_id
    svc = ConnectorService(
        db, Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN)
    )
    with pytest.raises(HTTPException) as preflight:
        await svc.create(
            ConnectorCreate(kind="abuseipdb", name="AbuseIPDB", config={"api_key": "k"},
                            mode=ActionMode.AUTO)
        )  # fmt: skip
    assert preflight.value.status_code == 422, "auto fails closed without an allowlist"
    abuse = await svc.create(
        ConnectorCreate(
            kind="abuseipdb", name="AbuseIPDB", config={"api_key": "k"}, mode=ActionMode.APPROVE
        )
    )
    assert abuse.config["api_key"] == "**********"
    await svc.create(ConnectorCreate(kind="greynoise", name="GreyNoise"))

    now = datetime.now(UTC)
    db.add(
        Ioc(
            workspace_id=ws, type=IocType.IPV4, value=ATTACKER, first_seen_at=now,
            last_seen_at=now, confidence=40, valid_until=now + timedelta(days=30),
        )
    )  # fmt: skip
    old = await _incident(db, sensor, "203.0.113.99", now - timedelta(hours=1))  # before cursor
    alert = await _incident(db, sensor, ATTACKER, now + timedelta(seconds=1))
    actor = KnownActor(workspace_id=ws, name="Pentest", policy=ActorPolicy.TAG,
                       match={"cidrs": ["198.51.100.0/24"]})  # fmt: skip
    db.add(actor)
    await db.flush()
    await _incident(db, sensor, "198.51.100.7", now + timedelta(seconds=2))  # allowlisted

    enriched, planned, executed = await runner.run_connectors(db, now + timedelta(minutes=1))
    assert (enriched, planned, executed) == (2, 1, 0), "approve mode waits for a person"
    page = await IocService(db, svc.role).list_iocs(
        CursorParams(limit=10, cursor=None), IocFilter()
    )
    verdicts = {e.connector_name: e.verdict for e in page.items[0].enrichments}
    assert verdicts == {"AbuseIPDB": "malicious", "GreyNoise": "malicious"}

    (action,) = await svc.actions([ConnectorActionStatus.PROPOSED])
    assert (action.target, action.alert_id) == (ATTACKER, alert.id) and old.id != alert.id
    assert action.request["techniques"] == ["T1078", "T1110"]
    await svc.decide(action.id, ConnectorActionDecision(approve=True))

    setup.clear()
    assert await runner.run_connectors(db, now + timedelta(minutes=2)) == (0, 0, 1)
    assert [r.url.path for r in setup] == ["/api/v2/report"]
    (done,) = await svc.actions([ConnectorActionStatus.DONE])
    assert "95%" in (done.detail or "")

    await _incident(db, sensor, ATTACKER, now + timedelta(minutes=3))
    assert (await runner.run_connectors(db, now + timedelta(minutes=4)))[1] == 0, "24 h dedup"
    row = await db.scalar(select(ConnectorInstance).where(ConnectorInstance.id == abuse.id))
    assert row is not None and row.usage_count == 2, "one lookup and one report"

    row.daily_quota = 2
    await db.commit()
    db.add(
        ConnectorAction(
            workspace_id=ws, connector_id=row.id, capability="share", action="report",
            target_type=IocType.IPV4, target="203.0.113.77", request={},
            status=ConnectorActionStatus.APPROVED,
        )
    )  # fmt: skip
    await db.commit()
    assert (await runner.run_connectors(db, now + timedelta(minutes=5)))[2] == 0, "quota spent"
