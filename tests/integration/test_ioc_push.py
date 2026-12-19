# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""IOC push to integrations on Postgres: cursor, confidence, revocations, lag, failures."""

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
from decoy.auth.types import Role
from decoy.db.enums import ActorType, DeliveryStatus, IocType, MemberRole
from decoy.db.models import Integration, Ioc, Sensor
from decoy.engine.deception_store import upsert_iocs
from decoy.engine.notify import iocs as push
from decoy.engine.types import IocCandidate
from decoy.integrations.schemas import IntegrationCreate, IntegrationUpdate
from decoy.integrations.service import IntegrationService
from decoy.integrations.types import SlackConfig, WebhookConfig

pytestmark = pytest.mark.anyio

NOW = datetime.now(UTC)


@pytest.fixture(autouse=True)
def encryption_key(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__ENCRYPTION_KEY", Fernet.generate_key().decode())
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]
    yield
    crypto._fernet.cache_clear()  # pyright: ignore[reportPrivateUsage]


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[list[dict[str, Any]]]:
    batches: list[list[dict[str, Any]]] = []

    async def _webhook(_cfg: WebhookConfig, items: list[dict[str, Any]]) -> None:
        batches.append(items)

    monkeypatch.setattr(push, "_webhook", _webhook)
    return batches


def _ioc(ws: uuid.UUID, value: str, changed: datetime, **kw: object) -> Ioc:
    return Ioc(
        **{
            "workspace_id": ws,
            "type": IocType.IPV4,
            "value": value,
            "first_seen_at": changed,
            "last_seen_at": changed,
            "confidence": 80,
            "valid_until": changed + timedelta(days=30),
            "state_changed_at": changed,
            **kw,
        }
    )


async def test_push_cursor_confidence_revocation_and_lag(
    db: AsyncSession, sensor: Sensor, sent: list[list[dict[str, Any]]]
) -> None:
    ws = sensor.workspace_id
    svc = IntegrationService(
        db, Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN)
    )
    with pytest.raises(HTTPException) as slack:
        await svc.create(
            IntegrationCreate(
                name="chat", config=SlackConfig(webhook_url="https://hooks.example.com/x"),
                send_iocs=True,
            )
        )  # fmt: skip
    assert slack.value.status_code == 422

    created = await svc.create(
        IntegrationCreate(
            name="soar", config=WebhookConfig(url="https://soar.example.com/hook"), send_iocs=True
        )
    )
    row = await db.get(Integration, created.id)
    assert row is not None and row.ioc_cursor_at is not None, "push starts from enabling"
    row.ioc_cursor_at = NOW - timedelta(hours=1)  # pretend it was enabled an hour ago
    await db.commit()

    old = NOW - timedelta(hours=2)
    db.add_all(
        [
            _ioc(ws, "203.0.113.1", old),  # before the cursor
            _ioc(ws, "203.0.113.2", NOW - timedelta(minutes=30)),
            _ioc(ws, "203.0.113.3", NOW - timedelta(minutes=20), confidence=20),
            _ioc(ws, "203.0.113.4", NOW - timedelta(minutes=10), confidence=20, revoked_at=NOW),
            _ioc(ws, "203.0.113.5", NOW - timedelta(seconds=30)),  # inside the lag window
        ]
    )
    await db.commit()

    assert await push.push_iocs(db, NOW) == 2
    (batch,) = sent
    assert [(i["value"], i["event"]) for i in batch] == [
        ("203.0.113.2", "ioc.upserted"),
        ("203.0.113.4", "ioc.revoked"),
    ]
    assert batch[0]["observable"]["type_id"] == 2
    assert await push.push_iocs(db, NOW) == 0, "nothing twice"
    assert await push.push_iocs(db, NOW + timedelta(minutes=3)) == 1, "lagged row goes next"

    async def _down(_cfg: WebhookConfig, _items: list[dict[str, Any]]) -> None:
        raise ConnectionError("unreachable")

    push._webhook = _down  # type: ignore[assignment]  # restored by the fixture teardown
    db.add(_ioc(ws, "203.0.113.6", NOW))
    await db.commit()
    assert await push.push_iocs(db, NOW + timedelta(minutes=10)) == 0
    await db.refresh(row)
    assert row.last_status is DeliveryStatus.FAILURE and "unreachable" in (row.last_error or "")
    cursor = row.ioc_cursor_at

    await svc.update(created.id, IntegrationUpdate(send_iocs=False))
    await svc.update(created.id, IntegrationUpdate(send_iocs=True))
    await db.refresh(row)
    assert row.ioc_cursor_at is not None and cursor is not None and row.ioc_cursor_at > cursor


async def test_sighting_after_expiry_is_a_state_change(db: AsyncSession, sensor: Sensor) -> None:
    ws = sensor.workspace_id
    long_ago = NOW - timedelta(days=60)
    db.add(_ioc(ws, "203.0.113.9", long_ago))
    await db.commit()
    cand = IocCandidate(
        type=IocType.IPV4, value="203.0.113.9", confidence=40, observed_at=NOW,
        event_id=uuid.uuid4(),
    )  # fmt: skip
    await upsert_iocs(db, ws, [cand])
    await db.commit()
    ioc = await db.scalar(
        select(Ioc).where(Ioc.value == "203.0.113.9").execution_options(populate_existing=True)
    )
    assert ioc is not None and ioc.state_changed_at > long_ago
    still = IocCandidate(
        type=IocType.IPV4, value="203.0.113.9", confidence=40, observed_at=NOW,
        event_id=uuid.uuid4(),
    )  # fmt: skip
    before = ioc.state_changed_at
    await upsert_iocs(db, ws, [still])
    await db.commit()
    again = await db.scalar(
        select(Ioc).where(Ioc.value == "203.0.113.9").execution_options(populate_existing=True)
    )
    assert again is not None and again.state_changed_at == before, "active re-sighting is not"
