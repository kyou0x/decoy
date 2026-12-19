# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Operation clustering on Postgres: create, idempotence, merge, exclusion, API."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import ActorPolicy, ActorType, Classification, MemberRole
from decoy.db.models import KnownActor, Operation, Sensor, Session
from decoy.engine.operations import cluster_operations
from decoy.operations.service import OperationService
from decoy.pagination import CursorParams
from decoy.sessions.service import SessionService

pytestmark = pytest.mark.anyio
TOOL = {"ja4h": "ge11nn050000_4740ae6347b0_000000000000_000000000000", "user_agent": "agent/1"}


async def _session(db: AsyncSession, sensor: Sensor, ip: str, at: datetime, **kw: Any) -> Session:
    kw.setdefault("scores", {"malicious": 40})
    s = Session(
        workspace_id=sensor.workspace_id,
        actor_key=f"ip:{ip}",
        first_seen_at=at,
        last_seen_at=at + timedelta(minutes=10),
        src_ips=[ip],
        techniques=[{"technique_id": "T1595"}],
        **kw,
    )
    db.add(s)
    await db.commit()
    return s


async def _op_of(db: AsyncSession, s: Session) -> uuid.UUID | None:
    return await db.scalar(select(Session.operation_id).where(Session.id == s.id))


async def test_cluster_merge_and_exclusion(db: AsyncSession, sensor: Sensor) -> None:
    now = datetime.now(UTC)
    t0 = now - timedelta(days=3)
    a = await _session(db, sensor, "203.0.113.10", t0, credential_lineage="handoff:h1", **TOOL)
    b = await _session(db, sensor, "203.0.113.20", t0, **TOOL)
    c = await _session(db, sensor, "192.0.2.50", t0 + timedelta(days=1),
                       credential_lineage="handoff:h1", scores={"malicious": 80})  # fmt: skip
    lone = await _session(db, sensor, "203.0.113.10", t0 + timedelta(days=2), user_agent="x/1")
    noise = await _session(db, sensor, "203.0.113.30", t0, classification=Classification.BACKGROUND_NOISE, **TOOL)  # fmt: skip
    old = await _session(db, sensor, "203.0.113.40", now - timedelta(days=30), **TOOL)

    assert await cluster_operations(db, now) == 3
    op_id = await _op_of(db, a)
    assert op_id is not None
    assert [await _op_of(db, s) for s in (b, c)] == [op_id, op_id]
    assert [await _op_of(db, s) for s in (lone, noise, old)] == [None, None, None]
    op = await db.scalar(select(Operation).where(Operation.id == op_id))
    assert op is not None
    assert (op.session_count, op.max_malicious, op.techniques) == (3, 80, ["T1595"])
    assert op.src_ips == ["192.0.2.50", "203.0.113.10", "203.0.113.20"]
    assert {tuple(e["signals"]) for e in op.evidence} == {
        ("handoff_lineage",),
        ("same_network", "ja4h", "user_agent", "timing"),
    }
    assert await cluster_operations(db, now) == 0, "a second sweep changes nothing"

    # A second operation, then a session bridging both: the larger one absorbs it.
    d = await _session(db, sensor, "198.51.100.10", t0, credential_lineage="handoff:h2", **TOOL)
    e = await _session(db, sensor, "198.51.100.200", t0 + timedelta(days=1), credential_lineage="handoff:h2")  # fmt: skip
    assert await cluster_operations(db, now) == 2
    small = await _op_of(db, d)
    assert small not in (None, op_id)
    # Same network, tooling and time as d; same handoff credential as a.
    f = await _session(db, sensor, "198.51.100.11", t0, credential_lineage="handoff:h1", **TOOL)
    await cluster_operations(db, now)
    assert [await _op_of(db, s) for s in (d, e)] == [op_id, op_id]
    assert await db.scalar(select(Operation).where(Operation.id == small)) is None
    op = await db.scalar(
        select(Operation).where(Operation.id == op_id).execution_options(populate_existing=True)
    )
    assert op is not None and op.session_count == 6

    # A session that turns out to be a known actor leaves the operation.
    actor = KnownActor(workspace_id=sensor.workspace_id, name="Red team",
                       policy=ActorPolicy.TAG, match={"cidrs": ["192.0.2.0/24"]})  # fmt: skip
    db.add(actor)
    await db.flush()
    c.known_actor_id = actor.id
    await db.commit()
    await cluster_operations(db, now)
    assert await _op_of(db, c) is None

    role = Role(
        type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.VIEWER
    )
    page = await OperationService(db, role).list_operations(CursorParams(limit=10, cursor=None))
    assert [o.id for o in page.items] == [op_id]
    assert page.items[0].label == f"OP-{op_id.hex[-6:].upper()}"
    detail = await OperationService(db, role).get(op_id)
    assert detail.session_count == 5 and detail.evidence
    members = await SessionService(db, role).list(
        CursorParams(limit=50, cursor=None), classification=None, st=None, min_score=None,
        score="malicious", decoy_id=None, operation_id=op_id, since=None,  # type: ignore[arg-type]
    )  # fmt: skip
    assert {s.id for s in members.items} == {a.id, b.id, d.id, e.id, f.id}
