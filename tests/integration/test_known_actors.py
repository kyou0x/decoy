# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Known actors end to end: service, engine policy, notification and rule 6."""

import contextlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import crypto
from decoy.alerts.schemas import AlertUpdate
from decoy.alerts.service import AlertService
from decoy.auth.types import Role
from decoy.db.enums import ActorPolicy, ActorType, AlertStatus, EventAction, MemberRole, Protocol
from decoy.db.models import Alert, Event, KnownActor, Sensor, Session
from decoy.engine.actors import attestation_header
from decoy.engine.pipeline import EngineCaches, process_event
from decoy.engine.types import KnownActorMatch
from decoy.ingest.schemas import EventBatch, EventIn, EventSource
from decoy.ingest.service import ingest_events
from decoy.known_actors.schemas import (
    KnownActorCreate,
    KnownActorSimulate,
    KnownActorUpdate,
    PrecisionSettingsUpdate,
)
from decoy.known_actors.service import KnownActorService, PrecisionSettingsService
from decoy.streams import AlertStreamMessage
from tests.integration.conftest import make_event

pytestmark = pytest.mark.anyio

HOST = "api.tessivabank.com.br"


class EngineRedis:
    """Locks are no-ops; XADD to the alert stream is recorded."""

    def __init__(self) -> None:
        self.alerts: list[uuid.UUID] = []

    def lock(self, *_: Any, **__: Any) -> contextlib.nullcontext[None]:
        return contextlib.nullcontext()

    async def xadd(self, _stream: str, fields: dict[Any, Any], **_: Any) -> None:
        self.alerts.append(AlertStreamMessage.from_fields(fields).alert_id)


@pytest.fixture(autouse=True)
def encryption_key(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]
    yield
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]


@pytest.fixture
def actors(db: AsyncSession, sensor: Sensor) -> KnownActorService:
    role = Role(type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN)
    return KnownActorService(db, role)


async def _send(
    db: AsyncSession, sensor: Sensor, redis: EngineRedis, path: str, *, key: tuple[str, str] | None,
    at: datetime, exempt: bool = False,
) -> Session:  # fmt: skip
    headers = {"User-Agent": "acme-scanner/2.1"}
    if key is not None:
        headers["X-Decoy-Attestation"] = attestation_header(
            key[0], key[1].encode(), int(at.timestamp()), "GET", HOST, path
        )
    ev = make_event(
        sensor,
        at,
        user_agent="acme-scanner/2.1",
        received_at=at,
        response_code=200,
        request={
            "http": {"method": "GET", "host": HOST, "path": path, "headers": headers},
            **({"exempt": True} if exempt else {}),
        },
    )
    db.add(ev)
    await db.commit()
    result = await process_event(db, redis, ev.id, sensor.workspace_id, EngineCaches())  # type: ignore[arg-type]
    session = await db.get(Session, result.session_id)
    assert session is not None
    await db.refresh(session)
    return session


async def _alerts(db: AsyncSession, session: Session) -> dict[str, Alert]:
    rows = await db.scalars(select(Alert).where(Alert.session_id == session.id))
    out = {a.rule_key: a for a in rows}
    for a in out.values():
        await db.refresh(a)
    return out


async def test_attested_actor_is_suppressed_until_it_uses_a_decoy(
    db: AsyncSession, sensor: Sensor, actors: KnownActorService
) -> None:
    saved = await actors.create(
        KnownActorCreate(
            name="ACME ASM",
            policy=ActorPolicy.SUPPRESS,
            match=KnownActorMatch(cidrs=["203.0.113.0/24"], attestation=True),
        )
    )
    secret, actor = saved.attestation_secret, saved.known_actor
    assert secret and actor.attestation_key_id
    assert (await actors.get(actor.id)).model_dump().get("attestation_secret") is None
    key = (actor.attestation_key_id, secret)
    redis, t = EngineRedis(), datetime.now(UTC)

    session = await _send(db, sensor, redis, "/openapi.json", key=key, at=t)
    alerts = await _alerts(db, session)
    assert session.known_actor_id == actor.id
    assert alerts["api-docs-recon"].status == AlertStatus.SUPPRESSED
    assert redis.alerts == [], "suppressed alerts are not notified"
    assert (await db.get(KnownActor, actor.id)).last_matched_at is not None  # type: ignore[union-attr]

    # Rule 6: an exploit payload is decoy use. Everything alerts, tagged with the actor.
    session = await _send(
        db, sensor, redis, "/../../etc/passwd", key=key, at=t + timedelta(seconds=2)
    )
    alerts = await _alerts(db, session)
    assert session.known_actor_id == actor.id
    assert alerts["exploit-payload"].status == AlertStatus.OPEN
    assert alerts["exploit-payload"].policy == ActorPolicy.TAG
    assert alerts["api-docs-recon"].status == AlertStatus.OPEN, "suppressed alert lifted"
    assert set(redis.alerts) == {alerts["exploit-payload"].id, alerts["api-docs-recon"].id}


async def test_unattested_request_lifts_a_downgrade(
    db: AsyncSession, sensor: Sensor, actors: KnownActorService
) -> None:
    saved = await actors.create(
        KnownActorCreate(
            name="ACME ASM",
            policy=ActorPolicy.DOWNGRADE,
            match=KnownActorMatch(cidrs=["203.0.113.0/24"], attestation=True),
        )
    )
    key = (saved.known_actor.attestation_key_id or "", saved.attestation_secret or "")
    redis, t = EngineRedis(), datetime.now(UTC)
    session = await _send(db, sensor, redis, "/api/whoami", key=key, at=t)
    priv = (await _alerts(db, session))["privilege-discovery"]
    assert (priv.severity.value, priv.original_severity, priv.policy) == (
        "low", "medium", ActorPolicy.DOWNGRADE
    )  # fmt: skip
    assert redis.alerts == [priv.id], "downgraded alerts are still notified"

    # A request without attestation: the session is no longer the known actor.
    session = await _send(db, sensor, redis, "/hello", key=None, at=t + timedelta(seconds=5))
    priv = (await _alerts(db, session))["privilege-discovery"]
    assert session.known_actor_id is None
    assert (priv.severity.value, priv.original_severity, priv.policy) == ("medium", None, None)
    assert redis.alerts == [priv.id, priv.id], "re-notified at its real severity"


async def test_lure_exempt_sessions_follow_the_workspace_policy(
    db: AsyncSession, sensor: Sensor, fake_redis: object
) -> None:
    role = Role(type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN)
    ev = EventIn(
        event_id=uuid.uuid4(),
        occurred_at=datetime.now(UTC),
        sensor_id=sensor.id,
        protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST,
        src=EventSource(ip="198.51.100.20"),
        exempt=True,
    )
    await ingest_events(db, sensor, EventBatch(events=[ev]))
    stored = await db.get(Event, ev.event_id)
    assert stored is not None and stored.request.get("exempt") is True

    redis, t = EngineRedis(), datetime.now(UTC)
    session = await _send(db, sensor, redis, "/openapi.json", key=None, at=t, exempt=True)
    tagged = (await _alerts(db, session))["api-docs-recon"]
    assert (tagged.status, tagged.policy, tagged.known_actor_id) == (
        AlertStatus.OPEN, ActorPolicy.TAG, None
    )  # fmt: skip
    assert "Lure-exempt client (tag)" in tagged.summary

    settings = await PrecisionSettingsService(db, role).update(
        PrecisionSettingsUpdate(exempt_policy=ActorPolicy.SUPPRESS)
    )
    assert (settings.exempt_policy, settings.noise_policy) == (
        ActorPolicy.SUPPRESS, ActorPolicy.DOWNGRADE
    )  # fmt: skip
    session = await _send(db, sensor, redis, "/api/whoami", key=None, at=t + timedelta(hours=2), exempt=True)  # fmt: skip
    assert (await _alerts(db, session))["privilege-discovery"].status == AlertStatus.SUPPRESSED


async def test_simulation_and_triage_stats(
    db: AsyncSession, sensor: Sensor, actors: KnownActorService
) -> None:
    redis, t = EngineRedis(), datetime.now(UTC)
    recon = await _send(db, sensor, redis, "/api/whoami", key=None, at=t - timedelta(hours=3))
    await _send(db, sensor, redis, "/../../etc/passwd", key=None, at=t)  # new session, uses a decoy

    sim = await actors.simulate(
        KnownActorSimulate(
            policy=ActorPolicy.DOWNGRADE, match=KnownActorMatch(cidrs=["203.0.113.0/24"])
        )
    )
    assert (sim.sessions_scanned, sim.sessions_matched) == (2, 2)
    assert sim.alerts_downgraded == 1, "privilege-discovery (medium) would become low"
    assert sim.alerts_protected >= 1, "the exploit session keeps its alerts (rule 6)"
    assert {s.effect for s in sim.sessions} == {ActorPolicy.DOWNGRADE, ActorPolicy.TAG}
    attested = await actors.simulate(
        KnownActorSimulate(
            policy=ActorPolicy.SUPPRESS,
            match=KnownActorMatch(cidrs=["203.0.113.0/24"], attestation=True),
        )
    )
    assert attested.sessions_matched == 0, "no key, no attested traffic"
    assert await actors.list() == [], "simulation stores nothing"

    priv = (await _alerts(db, recon))["privilege-discovery"]
    analyst = Role(
        type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN
    )
    await AlertService(db, analyst).update(priv.id, AlertUpdate(status=AlertStatus.FALSE_POSITIVE))
    stats = await AlertService(db, analyst).stats(30)
    row = next(r for r in stats.rules if r.rule_key == "privilege-discovery")
    assert (row.total, row.false_positive, row.false_positive_rate) == (1, 1, 1.0)
    exploit = next(r for r in stats.rules if r.rule_key == "exploit-payload")
    assert exploit.false_positive_rate is None


async def test_service_rules(actors: KnownActorService) -> None:
    created = await actors.create(
        KnownActorCreate(
            name="Pentest", policy=ActorPolicy.TAG, match=KnownActorMatch(user_agents=["pentest-x"])
        )
    )
    assert created.attestation_secret is None and created.known_actor.attestation_key_id is None
    with pytest.raises(HTTPException) as err:
        await actors.create(
            KnownActorCreate(
                name="Pentest", policy=ActorPolicy.TAG, match=KnownActorMatch(cidrs=["10.1.0.0/16"])
            )
        )
    assert err.value.status_code == 409
    with pytest.raises(HTTPException):
        await actors.rotate_key(created.known_actor.id)

    on = await actors.update(
        created.known_actor.id,
        KnownActorUpdate(match=KnownActorMatch(user_agents=["pentest-x"], attestation=True)),
    )
    assert on.attestation_secret and on.known_actor.attestation_key_id
    rotated = await actors.rotate_key(created.known_actor.id)
    assert rotated.attestation_secret != on.attestation_secret
    assert rotated.known_actor.attestation_key_id != on.known_actor.attestation_key_id
    off = await actors.update(
        created.known_actor.id, KnownActorUpdate(match=KnownActorMatch(user_agents=["pentest-x"]))
    )
    assert off.known_actor.attestation_key_id is None

    expiring = await actors.update(
        created.known_actor.id, KnownActorUpdate(expires_at=datetime(2030, 1, 1, tzinfo=UTC))
    )
    assert expiring.known_actor.expires_at is not None
    cleared = await actors.update(created.known_actor.id, KnownActorUpdate(expires_at=None))
    assert cleared.known_actor.expires_at is None
    await actors.delete(created.known_actor.id)
    assert await actors.list() == []
