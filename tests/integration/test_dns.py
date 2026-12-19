# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""DNS sensor end to end on Postgres: zone setting -> material -> sensor config -> ingest."""

import uuid
from collections.abc import Iterator
from datetime import UTC, datetime

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import crypto
from decoy.auth.types import Role
from decoy.db.enums import (
    ActorType,
    DecoyStatus,
    DecoyType,
    EventAction,
    MemberRole,
    Protocol,
    SensorKind,
)
from decoy.db.models import Decoy, Event, Sensor
from decoy.decoys.schemas import DecoyCreate, DecoyUpdate
from decoy.decoys.service import DecoyService
from decoy.dns.service import DnsSettingsService
from decoy.dns.types import DnsSettings
from decoy.ingest.schemas import DnsDetails, EventBatch, EventIn, EventSource
from decoy.ingest.service import build_sensor_config, ingest_events
from tests.integration.conftest import FakeRedis

pytestmark = pytest.mark.anyio

ZONE = "canary.example.com"
RESOLVER = "198.51.100.53"


@pytest.fixture(autouse=True)
def fernet(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]
    yield
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]


def dns_event(sensor: Sensor, labels: list[str], canary: str | None, rcode: str) -> EventIn:
    return EventIn(
        event_id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        sensor_id=sensor.id,
        canary_id=canary,
        protocol=Protocol.DNS,
        action=EventAction.DNS_QUERY,
        src=EventSource(ip=RESOLVER, port=53000),
        dns=DnsDetails(
            qname=".".join([*labels, ZONE]),
            qtype="A",
            labels=labels,
            rcode=rcode,
            resolver_ip=RESOLVER,
            ecs="203.0.113.0/24",
        ),
    )


async def test_zone_material_config_and_ingest(
    db: AsyncSession, sensor: Sensor, fake_redis: FakeRedis
) -> None:
    ws = sensor.workspace_id
    admin = Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN)

    decoys = DecoyService(db, admin)
    before = await decoys.create(DecoyCreate(name="before", type=DecoyType.API_TOKEN))
    assert ZONE not in "".join(f.content for f in before.artifact.files)

    with pytest.raises(ValueError):
        DnsSettings(zone="not a zone")
    assert (await DnsSettingsService(db, admin).put(DnsSettings(zone="Canary.Example.com."))).zone
    assert (await DnsSettingsService(db, admin).get()).zone == ZONE

    decoys = DecoyService(db, admin)
    doc = await decoys.create(DecoyCreate(name="runbook", type=DecoyType.DOCUMENT))
    canary = doc.decoy.canary_id
    assert f"{canary}.{ZONE}" in "".join(f.content for f in doc.artifact.files)
    # Existing decoys get the canary in their artifact as soon as the zone is set.
    old = await decoys.artifact(before.decoy.id)
    assert f"{before.decoy.canary_id}.{ZONE}" in "".join(f.content for f in old.files)
    disabled = await decoys.create(DecoyCreate(name="off", type=DecoyType.URL_CANARY))
    await decoys.update(disabled.decoy.id, DecoyUpdate(status=DecoyStatus.DISABLED))

    dns_sensor = Sensor(
        workspace_id=ws, name="dns-1", kind=SensorKind.DNS, hashed_token=uuid.uuid4().hex
    )
    db.add(dns_sensor)
    await db.commit()
    cfg = await build_sensor_config(db, dns_sensor)
    assert cfg.kind is SensorKind.DNS and cfg.dns_zone == ZONE
    # Every active decoy of the workspace, whatever sensor kind serves it; canary ids only.
    assert {d.canary_id for d in cfg.decoys} == {before.decoy.canary_id, canary}
    assert all(not d.token_sha256 and not d.lures for d in cfg.decoys)
    # Trap sensors do not get the zone.
    assert (await build_sensor_config(db, sensor)).dns_zone == ""

    batch = EventBatch(
        events=[
            dns_event(dns_sensor, ["www", canary], canary, "NOERROR"),
            dns_event(dns_sensor, ["mzxw6ytboi"], None, "NXDOMAIN"),
        ]
    )
    accepted = await ingest_events(db, dns_sensor, batch)
    assert accepted.accepted == 2
    rows = {
        e.canary_id: e
        for e in await db.scalars(select(Event).where(Event.sensor_id == dns_sensor.id))
    }
    hit = rows[canary]
    assert hit.decoy_id == doc.decoy.id and hit.canary_hit
    assert hit.request["dns"]["labels"] == ["www", canary]
    assert hit.request["dns"]["ecs"] == "203.0.113.0/24"
    assert hit.src_ip == RESOLVER and hit.response_code is None
    miss = rows[None]
    assert miss.decoy_id is None and not miss.canary_hit
    row = await db.get(Decoy, doc.decoy.id)
    await db.refresh(row)
    assert row is not None and row.trigger_count == 1

    # Turning the zone off: no more canaries in material, sensor config carries "".
    await DnsSettingsService(db, admin).put(DnsSettings(zone=""))
    assert (await build_sensor_config(db, dns_sensor)).dns_zone == ""
    plain = await DecoyService(db, admin).artifact(doc.decoy.id)
    assert ZONE not in "".join(f.content for f in plain.files)


async def test_dns_settings_require_workspace(db: AsyncSession, sensor: Sensor) -> None:
    other = Role(type=ActorType.USER, workspace_id=uuid.uuid4(), member_role=MemberRole.ADMIN)
    with pytest.raises(HTTPException):
        await DnsSettingsService(db, other).put(DnsSettings(zone=ZONE))
