# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Patient-zero hunts and telemetry findings on Postgres: queueing, execution over a fake
ClickHouse, persistence, the API, and analytics alerts next to decoy alerts."""

import uuid
from collections.abc import AsyncIterator, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from decoy import config
from decoy.analytics.clickhouse import QueryParam, TelemetryError, set_telemetry_client
from decoy.analytics.detectors import Finding, store_findings
from decoy.analytics.hunts import enqueue_hunts, run_hunts
from decoy.analytics.types import FindingExplanation
from decoy.api.app import create_app
from decoy.auth.dependencies import get_workspace_editor, get_workspace_role
from decoy.auth.types import Role
from decoy.db.engine import get_async_session
from decoy.db.enums import (
    ActorType,
    AlertSource,
    DecoyCategory,
    DecoyType,
    DetectorKind,
    HuntStatus,
    HuntTrigger,
    MemberRole,
    Severity,
)
from decoy.db.models import (
    Alert,
    AnalyticsFinding,
    AuditLog,
    Decoy,
    Hunt,
    HuntHit,
    Operation,
    Sensor,
    Session,
)

from .conftest import make_event

pytestmark = pytest.mark.anyio
CANARY = "k3x9q2m4p7"


class FakeClickHouse:
    """Returns the fixture rows of the queried table whose indicator is a bound value."""

    def __init__(self, rows: dict[str, list[dict[str, Any]]]) -> None:
        self.rows = rows
        self.fail = False

    async def query(
        self, sql: str, params: Mapping[str, QueryParam], *, max_rows: int
    ) -> list[dict[str, Any]]:
        if self.fail:
            raise TelemetryError("ClickHouse unreachable: ConnectError")
        table = sql.split("FROM ")[1].split()[0]
        values = set(params.get("values") or [])  # type: ignore[arg-type]
        return [r for r in self.rows.get(table, []) if r["indicator"] in values][:max_rows]

    async def server_version(self) -> str:
        return "25.8.1"

    async def table_stats(self) -> list[dict[str, Any]]:
        return [{"table": "dns_queries", "rows": 3, "bytes": 512, "latest": "2026-12-01T12:00:00Z"}]


def _row(ip: str, indicator: str, at: datetime, **kw: Any) -> dict[str, Any]:
    ts = at.isoformat().replace("+00:00", "Z")
    return {"host_ip": ip, "hostname": "", "indicator": indicator, "first_seen": ts,
            "last_seen": ts, "hits": 1, "detail": "", **kw}  # fmt: skip


@pytest.fixture
async def world(db: AsyncSession, sensor: Sensor) -> AsyncIterator[tuple[Session, FakeClickHouse]]:
    now = datetime.now(UTC)
    decoy = Decoy(
        workspace_id=sensor.workspace_id, name="Admin portal", type=DecoyType.HTTP_APP,
        category=DecoyCategory.SERVICE, canary_id=CANARY,
        token_public={"hostname": "admin.example.com", "url": "http://admin.example.com/login"},
    )  # fmt: skip
    db.add(decoy)
    await db.flush()
    session = Session(
        workspace_id=sensor.workspace_id, actor_key="ip:203.0.113.10",
        first_seen_at=now - timedelta(hours=1), last_seen_at=now, src_ips=["203.0.113.10"],
        decoy_ids=[decoy.id], ja4h="ge11nn050000_aaaa", user_agent="agent/1",
    )  # fmt: skip
    db.add(session)
    await db.flush()
    db.add(make_event(sensor, now - timedelta(hours=1), session_id=session.id, decoy_id=decoy.id,
                      canary_id=CANARY, canary_hit=True,
                      request={"fingerprint": {"ja4h": "ge11nn050000_bbbb"}}))  # fmt: skip
    # A session that never touched a decoy is never hunted.
    db.add(Session(workspace_id=sensor.workspace_id, actor_key="ip:203.0.113.99",
                   first_seen_at=now, last_seen_at=now, src_ips=["203.0.113.99"]))  # fmt: skip
    await db.commit()
    t = now - timedelta(days=2)
    fake = FakeClickHouse(
        {
            "dns_queries": [
                _row("10.0.0.21", CANARY, t + timedelta(minutes=5), hostname="ws-21"),
                _row("10.0.0.30", "admin.example.com", t + timedelta(minutes=50)),
            ],
            "network_flows": [
                _row("10.0.0.20", "203.0.113.10", t + timedelta(minutes=10)),
                _row("198.51.100.7", "203.0.113.10", t),
            ],
            "http_requests": [_row("10.0.0.40", "agent/1", t - timedelta(hours=1))],
        }
    )
    set_telemetry_client(fake)
    try:
        yield session, fake
    finally:
        set_telemetry_client(None)


async def _hunt(db: AsyncSession, session: Session) -> Hunt:
    hunt = await db.scalar(
        select(Hunt).where(Hunt.session_id == session.id).execution_options(populate_existing=True)
    )
    assert hunt is not None
    return hunt


async def test_hunt_queue_run_and_patient_zero(
    db: AsyncSession, world: tuple[Session, FakeClickHouse]
) -> None:
    session, _ = world
    assert await enqueue_hunts(db) == 1
    assert await enqueue_hunts(db) == 0, "unchanged session: nothing to queue"
    hunt = await _hunt(db, session)
    assert (hunt.status, hunt.trigger) == (HuntStatus.QUEUED, HuntTrigger.DECOY_TOUCH)
    assert hunt.indicators["canaries"] == [CANARY]
    assert hunt.indicators["decoy_hosts"] == ["admin.example.com"]
    assert hunt.indicators["src_ips"] == ["203.0.113.10"]
    assert hunt.indicators["ja4h"] == ["ge11nn050000_aaaa", "ge11nn050000_bbbb"]
    assert hunt.window_start == session.first_seen_at - timedelta(
        days=config.DECOY__HUNT_LOOKBACK_DAYS
    )

    assert await run_hunts(db, world[1]) == 1
    hunt = await _hunt(db, session)
    assert hunt.status == HuntStatus.DONE and hunt.hit_count == 5 and not hunt.truncated
    assert hunt.patient_zero_host == "10.0.0.21"
    ranks = dict(
        (await db.execute(select(HuntHit.host_ip, HuntHit.candidate_rank).where(
            HuntHit.hunt_id == hunt.id))).tuples().all()
    )  # fmt: skip
    assert ranks == {"10.0.0.21": 1, "10.0.0.20": 2, "10.0.0.30": 3,
                     "198.51.100.7": None, "10.0.0.40": None}  # fmt: skip

    # A new attacker address changes the indicators: the hunt is queued again.
    session.src_ips = [*session.src_ips, "203.0.113.11"]
    await db.commit()
    assert await enqueue_hunts(db) == 1
    assert (await _hunt(db, session)).status == HuntStatus.QUEUED


async def test_hunt_failure_is_retried_then_failed(
    db: AsyncSession, world: tuple[Session, FakeClickHouse], monkeypatch: pytest.MonkeyPatch
) -> None:
    session, fake = world
    monkeypatch.setattr(config, "DECOY__HUNT_MAX_ATTEMPTS", 2)
    fake.fail = True
    await enqueue_hunts(db)
    assert await run_hunts(db, fake) == 0
    hunt = await _hunt(db, session)
    assert (hunt.status, hunt.attempts) == (HuntStatus.QUEUED, 1) and hunt.error
    assert await run_hunts(db, fake) == 1
    assert (await _hunt(db, session)).status == HuntStatus.FAILED


@pytest.fixture
async def api(
    db_url: str, sensor: Sensor, world: tuple[Session, FakeClickHouse]
) -> AsyncIterator[httpx.AsyncClient]:
    engine = create_async_engine(db_url)
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def session() -> AsyncIterator[AsyncSession]:
        async with maker() as s:
            yield s

    role = Role(type=ActorType.USER, user_id=uuid.uuid4(), workspace_id=sensor.workspace_id,
                member_role=MemberRole.ANALYST)  # fmt: skip
    app = create_app()
    app.dependency_overrides[get_async_session] = session
    app.dependency_overrides[get_workspace_role] = lambda: role
    app.dependency_overrides[get_workspace_editor] = lambda: role
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://api.example.com"
    ) as client:
        yield client
    await engine.dispose()


async def test_hunts_api(
    api: httpx.AsyncClient,
    db: AsyncSession,
    sensor: Sensor,
    world: tuple[Session, FakeClickHouse],
) -> None:
    session, fake = world
    base = f"/api/v1/workspaces/{sensor.workspace_id}/analytics"
    r = await api.get(f"{base}/patient-zero", params={"session_id": str(session.id)})
    assert r.json()["status"] == "pending"

    await enqueue_hunts(db)
    await run_hunts(db, fake)
    hunt = await _hunt(db, session)

    page = (await api.get(f"{base}/hunts", params={"session_id": str(session.id)})).json()
    assert [h["id"] for h in page["items"]] == [str(hunt.id)]
    detail = (await api.get(f"{base}/hunts/{hunt.id}")).json()
    assert [h["host_ip"] for h in detail["hits"]][:3] == ["10.0.0.21", "10.0.0.20", "10.0.0.30"]
    assert detail["hits"][0]["indicator_kind"] == "canary"

    pz = (await api.get(f"{base}/patient-zero", params={"session_id": str(session.id)})).json()
    assert pz["status"] == "found"
    assert [c["host"] for c in pz["candidates"]] == ["10.0.0.21", "10.0.0.20", "10.0.0.30"]
    assert pz["candidates"][0]["hostname"] == "ws-21"
    assert pz["candidates"][0]["indicator_kinds"] == ["canary"]

    op = Operation(workspace_id=sensor.workspace_id, first_seen_at=session.first_seen_at,
                   last_seen_at=session.last_seen_at, session_count=1)  # fmt: skip
    db.add(op)
    await db.flush()
    session.operation_id = op.id
    await db.commit()
    by_op = (await api.get(f"{base}/patient-zero", params={"operation_id": str(op.id)})).json()
    assert by_op["candidates"][0]["host"] == "10.0.0.21"
    assert (await api.get(f"{base}/patient-zero")).status_code == 422
    other = await api.get(f"{base}/patient-zero", params={"session_id": str(uuid.uuid4())})
    assert other.json()["status"] == "pending" and other.json()["candidates"] == []

    r = await api.post(f"{base}/hunts", json={"session_id": str(session.id)})
    assert r.status_code == 202
    assert (r.json()["status"], r.json()["trigger"]) == ("queued", "manual")
    assert await db.scalar(select(func.count()).select_from(AuditLog).where(
        AuditLog.action == "hunt.create")) == 1  # fmt: skip
    assert (
        await api.post(f"{base}/hunts", json={"session_id": str(uuid.uuid4())})
    ).status_code == 404

    health = (await api.get(f"{base}/health")).json()
    assert (health["enabled"], health["reachable"], health["version"]) == (True, True, "25.8.1")
    assert health["hunts_queued"] == 1 and health["window_rules"] >= 7
    assert health["tables"][0]["table"] == "dns_queries"

    set_telemetry_client(None)
    disabled = (await api.get(f"{base}/health")).json()
    assert disabled["enabled"] is False and disabled["reachable"] is False
    assert (
        await api.post(f"{base}/hunts", json={"session_id": str(session.id)})
    ).status_code == 409


async def test_findings_raise_analytics_alerts_once(
    api: httpx.AsyncClient, db: AsyncSession, sensor: Sensor, world: tuple[Session, FakeClickHouse]
) -> None:
    session, _ = world
    decoy_alert = Alert(workspace_id=sensor.workspace_id, session_id=session.id,
                        rule_key="canary-token-used", source=AlertSource.RULE,
                        dedup_key=f"{session.id}:canary-token-used", title="Canary used",
                        severity=Severity.HIGH)  # fmt: skip
    db.add(decoy_alert)
    await db.commit()
    start = datetime(2026, 12, 1, 12, tzinfo=UTC)
    finding = Finding(
        detector=DetectorKind.WINDOW_RULE, key="dns-tunneling", title="DNS tunneling on 10.0.0.21",
        host_ip="10.0.0.21", hostname="ws-21", severity=Severity.HIGH, score=1.0,
        explanation=FindingExplanation(detector=DetectorKind.WINDOW_RULE, summary="tunnel"),
        techniques=("T1071.004",),
    )  # fmt: skip
    end = start + timedelta(hours=1)
    first = await store_findings(db, sensor.workspace_id, [finding], start=start, end=end)
    await db.commit()
    assert len(first) == 1
    assert await store_findings(db, sensor.workspace_id, [finding], start=start, end=end) == []
    await db.commit()
    alert = await db.get(Alert, first[0])
    assert alert is not None and alert.source == AlertSource.ANALYTICS
    assert alert.session_id is None and alert.techniques == ["T1071.004"]
    stored = await db.scalar(select(AnalyticsFinding).where(AnalyticsFinding.alert_id == alert.id))
    assert stored is not None and stored.host == "10.0.0.21"
    await db.refresh(decoy_alert)
    assert (decoy_alert.status, decoy_alert.severity) == ("open", Severity.HIGH)

    base = f"/api/v1/workspaces/{sensor.workspace_id}/analytics"
    page = (await api.get(f"{base}/findings", params={"host": "10.0.0.21"})).json()
    assert [f["alert_id"] for f in page["items"]] == [str(alert.id)]
    assert page["items"][0]["explanation"]["summary"] == "tunnel"
