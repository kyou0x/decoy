# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""IOC lifecycle on Postgres: validity, revocation, exports and incremental TAXII."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import Response
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import IOC_VALID_DAYS, ActorType, IocExportFormat, IocState, IocType, MemberRole
from decoy.db.models import Ioc, Sensor
from decoy.engine.deception_store import upsert_iocs
from decoy.engine.types import IocCandidate
from decoy.iocs.schemas import IocRevoke
from decoy.iocs.service import IocFilter, IocService
from decoy.pagination import CursorParams

pytestmark = pytest.mark.anyio

T0 = datetime.now(UTC) - timedelta(days=60)


def _cand(t: IocType, value: str, at: datetime) -> IocCandidate:
    return IocCandidate(type=t, value=value, confidence=40, observed_at=at, event_id=uuid.uuid4())


async def _objects(svc: IocService, added_after: datetime | None = None) -> tuple[list[dict], str]:
    resp = Response()
    env = await svc.taxii_objects(
        resp, added_after=added_after, limit=1000, next_cursor=None, match_type=None, match_id=None
    )
    return env.objects, resp.headers.get("X-TAXII-Date-Added-Last", "")


async def test_validity_revocation_and_incremental_taxii(db: AsyncSession, sensor: Sensor) -> None:
    ws = sensor.workspace_id
    svc = IocService(db, Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.ADMIN))
    # An address seen 60 days ago (expired after 30) and a token seen now.
    await upsert_iocs(db, ws, [_cand(IocType.IPV4, "203.0.113.5", T0)])
    await upsert_iocs(db, ws, [_cand(IocType.LURE_TOKEN, "tok-abcdef123456", datetime.now(UTC))])
    await db.commit()

    page = await svc.list_iocs(CursorParams(limit=50, cursor=None), IocFilter())
    by_value = {i.value: i for i in page.items}
    ip, tok = by_value["203.0.113.5"], by_value["tok-abcdef123456"]
    assert ip.valid_until == T0 + timedelta(days=IOC_VALID_DAYS[IocType.IPV4])
    assert (ip.state, tok.state) == (IocState.EXPIRED, IocState.ACTIVE)
    active = await svc.list_iocs(
        CursorParams(limit=50, cursor=None), IocFilter(states=[IocState.ACTIVE])
    )
    assert [i.value for i in active.items] == ["tok-abcdef123456"]

    # A new sighting extends validity and reactivates the address.
    await upsert_iocs(db, ws, [_cand(IocType.IPV4, "203.0.113.5", datetime.now(UTC))])
    await db.commit()
    first, last_added = await _objects(svc)
    assert {o["type"] for o in first} >= {"identity", "indicator", "observed-data"}

    revoked = await svc.revoke(ip.id, IocRevoke(reason="our vulnerability scanner"))
    assert revoked.state is IocState.REVOKED and revoked.revoked_reason
    await upsert_iocs(db, ws, [_cand(IocType.IPV4, "203.0.113.5", datetime.now(UTC))])
    await db.commit()
    row = await db.get(Ioc, ip.id)
    assert row is not None
    await db.refresh(row)
    assert row.revoked_at is not None and row.sighting_count == 3, "sightings keep it revoked"

    # Incremental poll: only the changed (revoked) IOC comes back, flagged revoked.
    changed, _ = await _objects(svc, datetime.fromisoformat(last_added.replace("Z", "+00:00")))
    indicators = [o for o in changed if o["type"] == "indicator"]
    assert len(indicators) == 1 and indicators[0]["revoked"] is True
    assert "203.0.113.5" in indicators[0]["pattern"]
    assert not any(o["type"] == "identity" for o in changed)

    csv = (await svc.export(IocExportFormat.CSV, IocFilter(states=[IocState.ACTIVE]))).body
    assert b"203.0.113.5" not in csv and b"tok-abcdef123456" in csv

    restored = await svc.restore(ip.id)
    assert restored.state is IocState.ACTIVE
    after, _ = await _objects(svc)
    ids = {o["id"] for o in after if o["type"] == "indicator" and "203.0.113.5" in o["pattern"]}
    assert ids and ids.isdisjoint({indicators[0]["id"]}), "restored IOC gets a new STIX id"
