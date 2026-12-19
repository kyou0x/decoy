# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Block feeds on Postgres: only active, non-allowlisted, non-known-actor indicators."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import ActorPolicy, ActorType, IocType, MemberRole
from decoy.db.models import Ioc, KnownActor, Sensor, Session
from decoy.feeds import service as feeds
from decoy.feeds.service import FeedService
from decoy.feeds.types import Allowlist, FeedKind, FeedSettings

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)


@pytest.fixture(autouse=True)
def documentation_ranges_count_as_attackers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fixtures use RFC 5737 addresses, which the built-in protection drops."""
    original = feeds.FeedService._allowlist

    async def _allowlist(self: FeedService, settings: FeedSettings) -> Allowlist:
        a = await original(self, settings)
        return Allowlist(a.networks, a.domains, protect_non_global=False)

    monkeypatch.setattr(feeds.FeedService, "_allowlist", _allowlist)


def _ioc(ws: uuid.UUID, t: IocType, value: str, **kw: object) -> Ioc:
    return Ioc(
        **{
            "workspace_id": ws,
            "type": t,
            "value": value,
            "first_seen_at": NOW - timedelta(hours=1),
            "last_seen_at": NOW,
            "confidence": 40,
            "valid_until": NOW + timedelta(days=30),
            **kw,
        }
    )


async def test_feed_contents_and_settings(db: AsyncSession, sensor: Sensor) -> None:
    ws = sensor.workspace_id
    svc = FeedService(db, Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN))
    with pytest.raises(HTTPException) as off:
        await svc.entries(FeedKind.IP)
    assert off.value.status_code == 404, "feeds are off by default"

    actor = KnownActor(
        workspace_id=ws,
        name="Pentest",
        policy=ActorPolicy.TAG,
        match={"cidrs": ["198.51.100.128/25"]},
    )
    db.add(actor)
    await db.flush()
    pentest_session = Session(
        workspace_id=ws,
        actor_key="ip:203.0.113.20",
        first_seen_at=NOW,
        last_seen_at=NOW,
        known_actor_id=actor.id,
    )
    db.add(pentest_session)
    await db.flush()
    db.add_all(
        [
            _ioc(ws, IocType.IPV4, "203.0.113.5"),
            _ioc(ws, IocType.IPV4, "203.0.113.6", confidence=20),
            _ioc(ws, IocType.IPV4, "203.0.113.7", revoked_at=NOW),
            _ioc(ws, IocType.IPV4, "203.0.113.8", valid_until=NOW - timedelta(days=1)),
            _ioc(ws, IocType.IPV4, "203.0.113.20", session_id=pentest_session.id),
            _ioc(ws, IocType.IPV4, "198.51.100.200"),
            _ioc(ws, IocType.IPV4, "192.0.2.44"),
            _ioc(ws, IocType.URL, "https://evil.example.net/stage2.sh"),
        ]
    )
    await db.commit()

    await svc.put_settings(FeedSettings(enabled=True, allowlist=["192.0.2.0/24"]))
    assert await svc.entries(FeedKind.IP) == ["203.0.113.5"]
    assert await svc.entries(FeedKind.URL) == ["evil.example.net/stage2.sh"]
    assert await svc.entries(FeedKind.DOMAIN) == ["evil.example.net"]
    stored = await svc.get_settings()
    assert stored.enabled and stored.allowlist == ["192.0.2.0/24"]
