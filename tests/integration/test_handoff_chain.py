# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""L3 breadcrumb chains on Postgres: issuance ladder, caps, acceptance, engine, operations."""

import contextlib
import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import config
from decoy.db.enums import (
    DECOY_TYPE_CATEGORY,
    DecoyStatus,
    DecoyType,
    EventAction,
    HandoffCredentialKind,
    Protocol,
    SensorKind,
)
from decoy.db.models import Alert, Decoy, Event, HandoffCredential, Sensor, Session
from decoy.engine.operations import cluster_operations
from decoy.engine.pipeline import EngineCaches, process_event
from decoy.engine.types import DeceptionRuleKey
from decoy.ingest.handoff import issue_handoff
from decoy.ingest.schemas import EventSource, HandoffRequest, HandoffResponse, SensorCredential
from decoy.ingest.service import build_sensor_config

pytestmark = pytest.mark.anyio

ISSUER_IP = "203.0.113.10"
USER_IP = "198.51.100.20"


class EngineRedis:
    """Locks are no-ops; alert publishing is dropped."""

    def lock(self, *_: Any, **__: Any) -> contextlib.nullcontext[None]:
        return contextlib.nullcontext()

    async def xadd(self, *_: Any, **__: Any) -> None:
        return None


def _sha(v: str) -> str:
    return hashlib.sha256(v.encode()).hexdigest()


def _event(sensor: Sensor, at: datetime, **kw: Any) -> Event:
    kw.setdefault("src_ip", ISSUER_IP)
    return Event(
        id=uuid.uuid4(), workspace_id=sensor.workspace_id, sensor_id=sensor.id, occurred_at=at,
        received_at=at, **kw,
    )  # fmt: skip


async def _decoy(
    db: AsyncSession, sensor: Sensor, t: DecoyType, canary: str, **public: Any
) -> Decoy:
    d = Decoy(
        workspace_id=sensor.workspace_id,
        name=f"{t.value} decoy",
        type=t,
        category=DECOY_TYPE_CATEGORY[t],
        status=DecoyStatus.ACTIVE,
        config={},
        token_public=public,
        canary_id=canary,
    )
    db.add(d)
    await db.commit()
    return d


async def _issue(db: AsyncSession, sensor: Sensor, canary: str, **kw: Any) -> HandoffResponse:
    kw.setdefault("trigger_event_id", uuid.uuid4())
    req = HandoffRequest(
        canary_id=canary, lure_id=f"{canary}:L3:x:0", src=EventSource(ip=ISSUER_IP), **kw
    )
    return await issue_handoff(db, sensor, req)


async def test_breadcrumb_chain(
    db: AsyncSession, sensor: Sensor, monkeypatch: pytest.MonkeyPatch
) -> None:
    ssh_sensor = Sensor(
        workspace_id=sensor.workspace_id, name="ssh-1", kind=SensorKind.SSH,
        hashed_token=uuid.uuid4().hex,
    )  # fmt: skip
    db.add(ssh_sensor)
    await db.commit()
    rest = await _decoy(db, sensor, DecoyType.REST_API, "chainrest",
                        hostname="api.example.com", url="https://api.example.com")  # fmt: skip
    aws = await _decoy(db, sensor, DecoyType.AWS_CREDENTIALS, "chainaws",
                       hostname="trap.example.com:8443", url="https://trap.example.com:8443")  # fmt: skip
    ssh = await _decoy(db, ssh_sensor, DecoyType.SSH_SERVICE, "chainssh",
                       hostname="bastion-01", ssh_host="ssh.example.com", ssh_port=2222)  # fmt: skip
    pg = await _decoy(db, sensor, DecoyType.DB_CREDENTIALS, "chainpg",
                      db_host="db.example.com", db_port=5433, database="ledger")  # fmt: skip
    spare = await _decoy(db, sensor, DecoyType.REST_API, "chainspare", hostname="crm.example.com")

    # L2 handoff (depth 0), then the ladder: REST -> AWS -> SSH -> DB.
    l2 = await _issue(db, sensor, rest.canary_id, kind=HandoffCredentialKind.API_TOKEN)
    assert l2.token and l2.target is None
    hop1 = await _issue(db, sensor, rest.canary_id, parent_public_id=_sha(l2.token))
    assert hop1.kind is HandoffCredentialKind.AWS_ACCESS_KEY and hop1.access_key_id
    assert hop1.target is not None
    assert (hop1.target.decoy_type, hop1.target.protocol) == (DecoyType.AWS_CREDENTIALS, "aws")
    assert (hop1.target.host, hop1.target.port) == ("trap.example.com", 8443)
    assert hop1.target.label == "default"

    trigger = _event(
        sensor, datetime.now(UTC) - timedelta(minutes=5), protocol=Protocol.AWS,
        action=EventAction.AWS_API_CALL, credential_used=hop1.access_key_id,
        decoy_id=aws.id, canary_id=aws.canary_id,
    )  # fmt: skip
    db.add(trigger)
    await db.commit()
    hop2 = await _issue(
        db, sensor, aws.canary_id, parent_public_id=hop1.access_key_id, trigger_event_id=trigger.id
    )
    assert hop2.kind is HandoffCredentialKind.PASSWORD and hop2.username and hop2.password
    assert hop2.target is not None and hop2.target.decoy_type is DecoyType.SSH_SERVICE
    assert (hop2.target.host, hop2.target.port, hop2.target.label) == (
        "ssh.example.com", 2222, "bastion-01",
    )  # fmt: skip
    hop3 = await _issue(db, ssh_sensor, ssh.canary_id, parent_public_id=hop2.username)
    assert hop3.kind is HandoffCredentialKind.PASSWORD and hop3.username
    assert hop3.target is not None and hop3.target.decoy_type is DecoyType.DB_CREDENTIALS
    assert (hop3.target.host, hop3.target.port, hop3.target.label) == (
        "db.example.com", 5433, "ledger",
    )  # fmt: skip

    rows = {
        h.id: h
        for h in await db.scalars(
            select(HandoffCredential).execution_options(populate_existing=True)
        )
    }
    assert [(rows[h.handoff_id].chain_depth, rows[h.handoff_id].target_decoy_id)
            for h in (l2, hop1, hop2, hop3)] == [(0, None), (1, aws.id), (2, ssh.id), (3, pg.id)]  # fmt: skip
    assert rows[hop3.handoff_id].parent_id == hop2.handoff_id

    # Idempotent per (parent, target): a retry returns the same credential.
    again = await _issue(db, sensor, rest.canary_id, parent_public_id=_sha(l2.token))
    assert (again.handoff_id, again.access_key_id, again.secret_access_key) == (
        hop1.handoff_id, hop1.access_key_id, hop1.secret_access_key,
    )  # fmt: skip

    # Unknown parent: 404. Depth cap: 409. Below the cap the ladder falls back to a
    # lower rung (the spare REST decoy) once deeper rungs are used up.
    with pytest.raises(HTTPException) as exc:
        await _issue(db, sensor, rest.canary_id, parent_public_id=_sha("dtk_not_issued"))
    assert exc.value.status_code == 404
    monkeypatch.setattr(config, "DECOY__HANDOFF_CHAIN_MAX_DEPTH", 3)
    with pytest.raises(HTTPException) as exc:
        await _issue(db, sensor, pg.canary_id, parent_public_id=hop3.username)
    assert exc.value.status_code == 409
    monkeypatch.setattr(config, "DECOY__HANDOFF_CHAIN_MAX_DEPTH", 4)
    hop4 = await _issue(db, sensor, pg.canary_id, parent_public_id=hop3.username)
    assert hop4.target is not None and hop4.kind is HandoffCredentialKind.API_TOKEN
    assert hop4.target.host == "crm.example.com"
    with pytest.raises(HTTPException) as exc:
        await _issue(db, sensor, spare.canary_id, parent_public_id=_sha(hop4.token or ""))
    assert exc.value.status_code == 409

    # Acceptance: each credential is accepted by its target decoy only.
    trap = {d.canary_id: d for d in (await build_sensor_config(db, sensor)).decoys}
    ssh_cfg = {d.canary_id: d for d in (await build_sensor_config(db, ssh_sensor)).decoys}
    assert hop1.access_key_id in trap[aws.canary_id].aws_access_key_ids
    assert hop1.access_key_id not in trap[rest.canary_id].aws_access_key_ids
    assert _sha(l2.token) in trap[rest.canary_id].token_sha256
    hop2_cred = SensorCredential(username=hop2.username, password_sha256=_sha(hop2.password))
    assert hop2_cred in ssh_cfg[ssh.canary_id].credentials
    assert hop2_cred not in trap[aws.canary_id].credentials
    assert hop3.username in {c.username for c in trap[pg.canary_id].credentials}
    assert _sha(hop4.token or "") in trap[spare.canary_id].token_sha256

    # Engine: the issuer session (presented hop1, was issued hop2) and a session from
    # another network presenting hop2.
    caches, redis = EngineCaches(), EngineRedis()
    issued = await process_event(db, redis, trigger.id, sensor.workspace_id, caches)  # type: ignore[arg-type]
    use = _event(
        ssh_sensor, datetime.now(UTC), protocol=Protocol.SSH, action=EventAction.SSH_AUTH,
        src_ip=USER_IP, credential_used=f"{hop2.username}:{hop2.password}",
        decoy_id=ssh.id, canary_id=ssh.canary_id, user_agent="SSH-2.0-Go",
    )  # fmt: skip
    db.add(use)
    await db.commit()
    used = await process_event(db, redis, use.id, sensor.workspace_id, caches)  # type: ignore[arg-type]
    assert issued.session_id and used.session_id and issued.session_id != used.session_id
    s_issuer = await db.get(Session, issued.session_id, populate_existing=True)
    s_user = await db.get(Session, used.session_id, populate_existing=True)
    assert s_issuer is not None and s_user is not None
    assert s_user.credential_lineage == hop2.credential_lineage
    assert s_issuer.credential_lineage == hop1.credential_lineage
    assert s_user.features["handoff_chain_depth"] == 2
    assert s_issuer.features["handoff_chain_depth"] == 1
    assert (await db.get(HandoffCredential, hop2.handoff_id, populate_existing=True)).issued_session_id == s_issuer.id  # type: ignore[union-attr]  # fmt: skip
    keys = set(await db.scalars(select(Alert.rule_key).where(Alert.session_id == s_user.id)))
    assert DeceptionRuleKey.HONEYTOKEN_CHAIN_FOLLOWED.value in keys

    # Operations: issuer and user are linked by the handoff lineage across networks.
    await cluster_operations(db, datetime.now(UTC))
    s_issuer = await db.get(Session, issued.session_id, populate_existing=True)
    s_user = await db.get(Session, used.session_id, populate_existing=True)
    assert s_issuer is not None and s_user is not None
    assert s_issuer.operation_id is not None and s_issuer.operation_id == s_user.operation_id
