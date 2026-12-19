# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Lure variant stats sweep, bandit choice in the sensor config, and served engagements."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import (
    DecoyCategory,
    DecoyStatus,
    DecoyType,
    EngagementStrategy,
    EventAction,
    HandoffCredentialKind,
    LureChannel,
    LureLayer,
    Protocol,
    SessionStatus,
)
from decoy.db.models import (
    Decoy,
    Event,
    HandoffCredential,
    LureVariantStat,
    Sensor,
    Session,
    Workspace,
)
from decoy.ingest.schemas import EventBatch, EventIn, EventSource
from decoy.ingest.service import build_sensor_config, ingest_events
from decoy.lures import service as lures_service
from decoy.lures.stats import refresh_variant_stats
from tests.integration.conftest import FakeRedis, make_event

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)
CANARY = "cnryengage1"
NOTE = (LureLayer.L1, LureChannel.HTTP_JSON_NOTE)


async def _decoy(db: AsyncSession, sensor: Sensor) -> Decoy:
    d = Decoy(
        workspace_id=sensor.workspace_id,
        name="Payments API",
        type=DecoyType.REST_API,
        category=DecoyCategory.SERVICE,
        status=DecoyStatus.ACTIVE,
        token_public={"hostname": "api.example.com"},
        canary_id=CANARY,
    )
    db.add(d)
    await db.commit()
    return d


async def _session(
    db: AsyncSession, sensor: Sensor, ip: str, *, last_seen: datetime = NOW, **kw: Any
) -> Session:
    s = Session(
        workspace_id=sensor.workspace_id,
        actor_key=f"ip:{ip}:{uuid.uuid4().hex[:6]}",
        first_seen_at=last_seen - timedelta(minutes=5),
        last_seen_at=last_seen,
        src_ips=[ip],
        **kw,
    )
    db.add(s)
    await db.commit()
    return s


def _lure(layer: str, channel: str, variant: int, token: str | None = None) -> dict[str, Any]:
    return {"layer": layer, "channel": channel, "variant": variant, "token": token,
            "lure_id": f"{CANARY}:{layer}:{channel}:{variant}"}  # fmt: skip


async def test_ingest_keeps_lures_served(
    db: AsyncSession, sensor: Sensor, fake_redis: FakeRedis
) -> None:
    ids = [f"{CANARY}:L1:http_json_note:2", f"{CANARY}:L2:http_error_body:5"]
    ev = EventIn(
        event_id=uuid.uuid4(),
        occurred_at=NOW,
        sensor_id=sensor.id,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src=EventSource(ip="203.0.113.10"),
        lures_served=ids,
    )
    await ingest_events(db, sensor, EventBatch(events=[ev]))
    stored = await db.scalar(select(Event).where(Event.id == ev.event_id))
    assert stored is not None and stored.request["lures_served"] == ids


async def test_stats_sweep_from_events_is_idempotent(db: AsyncSession, sensor: Sensor) -> None:
    deep = {"susceptibility": {"max_layer": "L4"}, "disclosure_count": 1}
    a = await _session(db, sensor, "203.0.113.10", features=deep)
    b = await _session(
        db, sensor, "198.51.100.20", features={"susceptibility": {"max_layer": "L0"}}
    )
    c = await _session(db, sensor, "192.0.2.30")
    t = NOW - timedelta(hours=1)
    served = [f"{CANARY}:L1:http_json_note:2", f"{CANARY}:L1:http_html_comment:0", "junk"]
    db.add_all(
        [
            make_event(sensor, t, session_id=a.id, request={"lures_served": served}),
            make_event(sensor, t, session_id=a.id,
                       request={"lure": _lure("L1", "http_json_note", 2, "abcdefghijkl")}),
            make_event(sensor, t, session_id=a.id, request={
                "lure": _lure("L4", "http_tarpit_records", 1),
                "tarpit": {"depth": 1, "bytes": 5000, "elapsed_ms": 1000}}),
            make_event(sensor, t, session_id=a.id, request={
                "lure": _lure("L4", "http_tarpit_records", 1),
                "tarpit": {"depth": 2, "bytes": 7000, "elapsed_ms": 4000}}),
            make_event(sensor, t, session_id=a.id, request={
                "lure": _lure("L2", "http_registration", 4), "disclosure": {"model": "m"}}),
            make_event(sensor, t, session_id=b.id,
                       request={"lures_served": [f"{CANARY}:L1:http_json_note:2"]}),
            make_event(sensor, t, session_id=b.id, request={"lure": _lure("L0", "http_robots_txt", 3)}),
            # Ignored: exempt, outside the window, not yet sessionized.
            make_event(sensor, t, session_id=c.id,
                       request={"exempt": True, "lures_served": [f"{CANARY}:L1:http_json_note:2"]}),
            make_event(sensor, NOW - timedelta(days=40), session_id=c.id,
                       request={"lures_served": [f"{CANARY}:L1:http_json_note:2"]}),
            make_event(sensor, t, request={"lures_served": [f"{CANARY}:L1:http_json_note:2"]}),
        ]
    )  # fmt: skip
    d = await _decoy(db, sensor)
    db.add(
        HandoffCredential(
            workspace_id=sensor.workspace_id,
            decoy_id=d.id,
            kind=HandoffCredentialKind.API_TOKEN,
            lure_id=f"{CANARY}:L3:http_registration:1",
            trigger_event_id=uuid.uuid4(),
            credential_lineage="handoff:x",
            public_id="p" * 64,
            secret_sha256="s" * 64,
            src_ip="203.0.113.10",
            issued_session_id=a.id,
            use_count=2,
        )
    )
    stale = LureVariantStat(workspace_id=sensor.workspace_id, layer="L1", channel="ssh_motd",
                            variant=0, impressions=9, window_start=t, updated_at=t)  # fmt: skip
    db.add(stale)
    await db.commit()

    async def snapshot() -> dict[tuple[str, str, int], tuple[int, ...]]:
        rows = (await db.scalars(select(LureVariantStat))).all()
        return {
            (r.layer, r.channel, r.variant): (
                r.impressions, r.sessions, r.conversions, r.dwell_ms, r.bytes
            )
            for r in rows
        }  # fmt: skip

    assert await refresh_variant_stats(db, NOW) == 6
    expected = {
        ("L1", "http_json_note", 2): (2, 2, 1, 0, 0),
        ("L1", "http_html_comment", 0): (1, 1, 0, 0, 0),
        ("L4", "http_tarpit_records", 1): (2, 1, 1, 4000, 12000),
        ("L0", "http_robots_txt", 3): (1, 1, 0, 0, 0),
        ("L2", "http_registration", 4): (1, 1, 1, 0, 0),
        ("L3", "http_registration", 1): (1, 1, 1, 0, 0),
    }
    assert await snapshot() == expected
    ids = set((await db.scalars(select(LureVariantStat.id))).all())
    assert await refresh_variant_stats(db, NOW + timedelta(minutes=10)) == 6
    assert await snapshot() == expected, "a second sweep recomputes the same counts"
    assert set((await db.scalars(select(LureVariantStat.id))).all()) == ids


def _note_variant(cfg: Any) -> int:
    (lure,) = [lu for lu in cfg.decoys[0].lures if (lu.layer, lu.channel) == NOTE]
    return lure.variant


async def _set_stats(db: AsyncSession, sensor: Sensor, best: int) -> None:
    await db.execute(LureVariantStat.__table__.delete())
    for v in range(8):
        db.add(
            LureVariantStat(
                workspace_id=sensor.workspace_id, layer=NOTE[0].value, channel=NOTE[1].value,
                variant=v, impressions=100, sessions=50, conversions=40 if v == best else 2,
                window_start=NOW - timedelta(days=30),
            )
        )  # fmt: skip
    await db.commit()


async def test_config_serves_bandit_choice_and_engagements(
    db: AsyncSession, sensor: Sensor, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lures_service, "BANDIT_MIN_IMPRESSIONS", 100)
    d = await _decoy(db, sensor)
    seeded = lures_service.pick_variant(config.lure_seed(), str(d.id), *NOTE, 8)

    fresh = await build_sensor_config(db, sensor)
    assert _note_variant(fresh) == seeded, "no statistics: seeded pick (fresh install)"
    assert fresh.engagements == []

    best = (seeded + 1) % 8
    await _set_stats(db, sensor, best)
    chosen = await build_sensor_config(db, sensor)
    assert _note_variant(chosen) == best
    assert chosen.decoys[0].lures[0].lure_id.startswith(f"{CANARY}:")
    assert chosen.config_version != fresh.config_version
    assert (await build_sensor_config(db, sensor)).config_version == chosen.config_version

    other = (seeded + 2) % 8
    await _set_stats(db, sensor, other)
    moved = await build_sensor_config(db, sensor)
    assert _note_variant(moved) == other
    assert moved.config_version not in (fresh.config_version, chosen.config_version)

    ws = await db.get(Workspace, sensor.workspace_id)
    assert ws is not None
    ws.lure_settings = {"variant_selection": "seeded"}
    await db.commit()
    assert _note_variant(await build_sensor_config(db, sensor)) == seeded
    ws.lure_settings = {}
    await db.commit()

    # Engagements: active sessions with a strategy, most recent first, one per IP.
    await _session(db, sensor, "203.0.113.10", last_seen=NOW - timedelta(minutes=9),
                   engagement_strategy=EngagementStrategy.ATTRIBUTE)  # fmt: skip
    burn = await _session(db, sensor, "203.0.113.10", engagement_strategy=EngagementStrategy.BURN)
    obs = await _session(db, sensor, "198.51.100.20", last_seen=NOW - timedelta(minutes=1),
                         engagement_strategy=EngagementStrategy.OBSERVE)  # fmt: skip
    await _session(db, sensor, "192.0.2.30", engagement_strategy=EngagementStrategy.BURN,
                   status=SessionStatus.CLOSED)  # fmt: skip
    await _session(db, sensor, "192.0.2.40")
    await _session(db, sensor, "192.0.2.50", engagement_strategy=EngagementStrategy.BURN,
                   last_seen=NOW - timedelta(hours=2))  # fmt: skip
    cfg = await build_sensor_config(db, sensor)
    got = [(e.src_ip, e.strategy) for e in cfg.engagements]
    assert got == [
        ("203.0.113.10", EngagementStrategy.BURN),
        ("198.51.100.20", EngagementStrategy.OBSERVE),
    ]
    gap = timedelta(seconds=config.DECOY__SESSION_GAP_SECONDS)
    for e, s in zip(cfg.engagements, (burn, obs), strict=True):
        assert s.last_seen_at + gap <= e.expires_at < s.last_seen_at + gap + timedelta(minutes=1)
    assert cfg.config_version != moved.config_version

    obs.engagement_strategy = EngagementStrategy.ATTRIBUTE
    await db.commit()
    changed = await build_sensor_config(db, sensor)
    assert changed.config_version != cfg.config_version

    ws.lure_settings = {"engagement": False}
    await db.commit()
    assert (await build_sensor_config(db, sensor)).engagements == []
