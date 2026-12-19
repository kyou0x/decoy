# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Honeynet on Postgres: preflight persistence, controller cell lifecycle (fake runtime),
sensor routes, cell event join, attribution, and the migration round trip."""

import dataclasses
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from decoy.auth.types import Role
from decoy.db.enums import (
    ActorType,
    DecoyCategory,
    DecoyStatus,
    DecoyType,
    EventAction,
    HoneynetCellStatus,
    MemberRole,
    Protocol,
)
from decoy.db.models import (
    Decoy,
    Event,
    HandoffCredential,
    HoneynetCell,
    HoneynetPreflight,
    Sensor,
    Session,
)
from decoy.engine.sessionize import cell_actor_key
from decoy.honeynet.controller import HoneynetController
from decoy.honeynet.preflight import latest_preflight, preflight_gate, store_preflight
from decoy.honeynet.service import HoneynetService
from decoy.honeynet.settings import HoneynetSettings
from decoy.honeynet.types import (
    CellSpec,
    PreflightCheck,
    PreflightCheckKey,
    PreflightReport,
    ProbeRun,
    ProbeSpec,
    RuntimeInfo,
)
from decoy.ingest.service import build_sensor_config
from tests.integration.conftest import migrate

pytestmark = pytest.mark.anyio
SETTINGS = HoneynetSettings(enabled=True, max_cells=1, cell_ttl_s=3600, idle_s=900)


@pytest.fixture(autouse=True)
def _lure_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DECOY__LURE_SEED", "test-seed")  # sensor config derives lure material


class FakeRuntime:
    """Records cell creation/teardown; `fail_create` simulates a broken image."""

    def __init__(self) -> None:
        self.cells: dict[str, CellSpec] = {}
        self.destroyed: list[str] = []
        self.fail_create = False

    async def info(self) -> RuntimeInfo:
        return RuntimeInfo("hn1", "27.0", frozenset({"runsc"}), frozenset())

    async def create_cell(self, spec: CellSpec) -> dict[str, str]:
        self.cells[spec.cell_key] = spec
        if self.fail_create:
            raise RuntimeError("image decoy-honeynet/dc:0.1.0 not found")
        return {
            c.role.value: f"{spec.cell_key}{c.role.value}".ljust(64, "0") for c in spec.containers
        }

    async def destroy_cell(self, cell_key: str) -> None:
        self.cells.pop(cell_key, None)
        self.destroyed.append(cell_key)

    async def list_cells(self) -> set[str]:
        return set(self.cells)

    async def run_probe(self, spec: ProbeSpec) -> ProbeRun:
        return ProbeRun(1, "")  # a controller re-run fails: proves the fail-closed teardown

    async def aclose(self) -> None:
        return None


def _report(settings: HoneynetSettings, passed: bool = True) -> PreflightReport:
    checks = tuple(
        PreflightCheck(key=k, title=k.value, passed=passed or k != PreflightCheckKey.EGRESS_BLOCKED,
                       detail="test")
        for k in PreflightCheckKey
    )  # fmt: skip
    return PreflightReport(settings.config_hash(), "unix:///var/run/docker.sock", checks)


async def _session(db: AsyncSession, sensor: Sensor, ip: str, now: datetime, **kw: Any) -> Session:
    s = Session(
        workspace_id=sensor.workspace_id, actor_key=f"actor:{ip}", first_seen_at=now,
        last_seen_at=now, src_ips=[ip], **kw,
    )  # fmt: skip
    db.add(s)
    await db.commit()
    return s


async def test_preflight_persistence_and_gate(db: AsyncSession) -> None:
    now = datetime.now(UTC)
    assert not (await preflight_gate(db, SETTINGS, now)).ok
    row = await store_preflight(db, _report(SETTINGS), triggered_by="cli")
    stored = await latest_preflight(db)
    assert stored is not None and stored.id == row.id and stored.passed
    assert [c["key"] for c in stored.checks] == [k.value for k in PreflightCheckKey]
    assert (await preflight_gate(db, SETTINGS, now)).ok
    changed = dataclasses.replace(SETTINGS, runtime="kata")
    assert not (await preflight_gate(db, changed, now)).ok, "config change must reopen the gate"
    await store_preflight(db, _report(SETTINGS, passed=False), triggered_by="cli")
    assert not (await preflight_gate(db, SETTINGS, now)).ok, "the latest run decides"


async def test_cell_lifecycle(db: AsyncSession, sensor: Sensor) -> None:
    now = datetime.now(UTC)
    rt = FakeRuntime()
    ctl = HoneynetController(SETTINGS, rt, b"k" * 32)
    hot = await _session(db, sensor, "203.0.113.20", now, scores={"malicious": 91})
    await _session(db, sensor, "203.0.113.21", now - timedelta(seconds=5),
                   features={"handoff_credentials_used": 1})  # fmt: skip
    await _session(db, sensor, "203.0.113.22", now, scores={"malicious": 20})
    aws = Decoy(workspace_id=sensor.workspace_id, type=DecoyType.AWS_CREDENTIALS,
                category=DecoyCategory.CREDENTIAL, status=DecoyStatus.ACTIVE, name="aws",
                canary_id="awsdecoy01", token_public={}, config={})  # fmt: skip
    db.add(aws)
    await db.commit()

    # Fail closed: qualifying sessions, but no preflight yet.
    res = await ctl.tick(db, now)
    assert not res.allocated and not rt.cells
    assert await db.scalar(select(HoneynetCell.id)) is None

    pf = await store_preflight(db, _report(SETTINGS), triggered_by="cli")
    res = await ctl.tick(db, now)
    assert len(res.allocated) == 1, "max_cells=1 caps allocation"
    cell = await db.scalar(select(HoneynetCell).where(HoneynetCell.id == res.allocated[0]))
    assert cell is not None
    assert (cell.status, cell.session_id, cell.trigger) == (
        HoneynetCellStatus.RUNNING,
        hot.id,
        "malicious>=80",
    )
    assert cell.preflight_id == pf.id and cell.config_hash == SETTINGS.config_hash()
    assert set(cell.containers) == {"web", "host", "db", "dc", "imds"}
    assert cell.watermark in cell.markers and cell.cell_key in rt.cells
    assert all(
        c.name.startswith(f"decoy-hn-{cell.cell_key}-") for c in rt.cells[cell.cell_key].containers
    )
    # The IMDS key became a honeytoken on the workspace's AWS decoy.
    hc = await db.scalar(select(HandoffCredential).where(HandoffCredential.decoy_id == aws.id))
    assert hc is not None and hc.public_id in cell.markers and hc.issued_session_id == hot.id

    assert not (await ctl.tick(db, now)).allocated, "no second cell while one runs"

    # Sensors get a per-source route; host events of the cell join the attacker's actor.
    cfg = await build_sensor_config(db, sensor)
    assert [r.src_ips for r in cfg.honeynet_routes] == [["203.0.113.20"]]
    route = cfg.honeynet_routes[0]
    assert route.http_upstream == f"http://decoy-hn-{cell.cell_key}-web:8080"
    assert route.containers["web"] == cell.containers["web"]
    ev = Event(id=uuid.uuid4(), workspace_id=sensor.workspace_id, occurred_at=now,
               protocol=Protocol.HOST, action=EventAction.PROCESS_EXEC, src_ip="203.0.113.20",
               request={"cell_id": str(cell.id), "host": {"cmdline": "id"}})  # fmt: skip
    assert await cell_actor_key(db, ev) == hot.actor_key

    role = Role(type=ActorType.USER, workspace_id=sensor.workspace_id,
                member_role=MemberRole.VIEWER)  # fmt: skip
    hits = await HoneynetService(db, role).attribution(cell.markers[-1])
    assert [h.cell_id for h in hits] == [cell.id]
    assert await HoneynetService(db, role).attribution("wm-not-planted") == []
    status = await HoneynetService(db, role).status(SETTINGS)
    assert status.cells_allowed and status.live_cells == 1

    # TTL: the cell goes, and the slot is reused for the next qualifying actor.
    res = await ctl.tick(db, now + timedelta(hours=1, seconds=1))
    assert cell.id in res.stopped and cell.cell_key in rt.destroyed
    await db.refresh(cell)
    assert (cell.status, cell.stop_reason) == (HoneynetCellStatus.STOPPED, "ttl")
    assert (await build_sensor_config(db, sensor)).honeynet_routes == []


async def test_failed_preflight_and_runtime_errors_close_cells(
    db: AsyncSession, sensor: Sensor
) -> None:
    now = datetime.now(UTC)
    settings = dataclasses.replace(SETTINGS, max_cells=2)
    rt = FakeRuntime()
    ctl = HoneynetController(settings, rt, b"k" * 32)
    await _session(db, sensor, "198.51.100.30", now, scores={"malicious": 95})
    await store_preflight(db, _report(settings), triggered_by="cli")
    [cell_id] = (await ctl.tick(db, now)).allocated

    # Broken image: the row is marked failed and the partial cell removed.
    await _session(db, sensor, "198.51.100.31", now, scores={"malicious": 99})
    rt.fail_create = True
    res = await ctl.tick(db, now)
    assert len(res.failed) == 1
    failed = await db.scalar(select(HoneynetCell).where(HoneynetCell.id == res.failed[0]))
    assert failed is not None and failed.status == HoneynetCellStatus.FAILED and failed.error
    assert failed.cell_key in rt.destroyed

    # The periodic re-run fails (probe broken): every running cell is torn down.
    res = await ctl.tick(db, now + timedelta(seconds=settings.preflight_rerun_s + 5))
    assert res.preflight_rerun and res.stopped == {cell_id: res.stopped[cell_id]}
    cell = await db.scalar(select(HoneynetCell).where(HoneynetCell.id == cell_id))
    assert cell is not None and cell.stop_reason == "preflight"
    latest = await db.scalar(
        select(HoneynetPreflight).order_by(HoneynetPreflight.created_at.desc()).limit(1)
    )
    assert latest is not None and latest.triggered_by == "controller" and not latest.passed


async def test_manual_stop_request(db: AsyncSession, sensor: Sensor) -> None:
    now = datetime.now(UTC)
    rt = FakeRuntime()
    ctl = HoneynetController(SETTINGS, rt, b"k" * 32)
    await _session(db, sensor, "192.0.2.40", now, scores={"malicious": 85})
    await store_preflight(db, _report(SETTINGS), triggered_by="cli")
    [cell_id] = (await ctl.tick(db, now)).allocated
    admin = Role(type=ActorType.USER, workspace_id=sensor.workspace_id,
                 member_role=MemberRole.ADMIN, user_id=uuid.uuid4())  # fmt: skip
    await HoneynetService(db, admin).request_stop(cell_id)
    assert (await build_sensor_config(db, sensor)).honeynet_routes == [], "routing stops at once"
    res = await ctl.tick(db, datetime.now(UTC))
    assert res.stopped == {cell_id: res.stopped[cell_id]} and res.stopped[cell_id] == "manual"


async def test_migration_round_trip(empty_db_url: str) -> None:
    migrate(empty_db_url, "upgrade", "head")
    engine = create_async_engine(empty_db_url)
    async with engine.begin() as conn:
        org = uuid.uuid4()
        ws = uuid.uuid4()
        await conn.execute(
            text("INSERT INTO organizations (id, name, slug) VALUES (:i, 'Example', 'ex')"),
            {"i": org},
        )
        await conn.execute(
            text(
                "INSERT INTO workspaces (id, organization_id, name, slug) VALUES (:i, :o, 'W', 'w')"
            ),
            {"i": ws, "o": org},
        )
        await conn.execute(
            text(
                "INSERT INTO sensors (id, workspace_id, name, kind, hashed_token) VALUES (:i, :w, 'hn', 'honeynet', 'x')"
            ),
            {"i": uuid.uuid4(), "w": ws},
        )
        await conn.execute(
            text(
                "INSERT INTO events (id, workspace_id, occurred_at, protocol, action, src_ip) VALUES (:i, :w, now(), 'host', 'file.read', '203.0.113.9')"
            ),
            {"i": uuid.uuid4(), "w": ws},
        )
        await conn.execute(
            text(
                "INSERT INTO events (id, workspace_id, occurred_at, protocol, action, src_ip) VALUES (:i, :w, now(), 'http', 'http.request', '203.0.113.9')"
            ),
            {"i": uuid.uuid4(), "w": ws},
        )
    await engine.dispose()

    migrate(empty_db_url, "downgrade", "0020")
    engine = create_async_engine(empty_db_url)
    async with engine.connect() as conn:
        labels = set((await conn.execute(text(
            "SELECT enumlabel FROM pg_enum WHERE enumtypid IN "
            "('protocol'::regtype, 'event_action'::regtype, 'sensor_kind'::regtype)"
        ))).scalars())  # fmt: skip
        events = (await conn.execute(text("SELECT count(*) FROM events"))).scalar_one()
        tables = (await conn.execute(text("SELECT to_regclass('honeynet_cells')"))).scalar_one()
    await engine.dispose()
    assert not labels & {"host", "process.exec", "file.read", "net.flow", "honeynet"}
    # Values added by earlier revisions survive the enum rebuild.
    assert {"http", "http.request", "trap", "dns", "dns.query"} <= labels
    assert (events, tables) == (1, None)
    migrate(empty_db_url, "upgrade", "head")
