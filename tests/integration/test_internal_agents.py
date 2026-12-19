# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Internal AI agents end to end: AI findings instead of SOC alerts, rule 6, gateway
attestation on MCP, finding triage (audited) and notification."""

import contextlib
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from decoy import crypto
from decoy.ai_findings.schemas import AiFindingUpdate
from decoy.ai_findings.service import AiFindingService
from decoy.auth.types import Role
from decoy.db.enums import (
    ActorPolicy,
    ActorType,
    AiFindingStatus,
    AiFindingTrigger,
    DecoyCategory,
    DecoyType,
    EventAction,
    IntegrationType,
    LureLayer,
    MemberRole,
    Protocol,
    Severity,
)
from decoy.db.models import AiFinding, Alert, AuditLog, Decoy, Integration, Sensor, Session
from decoy.engine.actors import attestation_header
from decoy.engine.notify import ai_findings as finding_notify
from decoy.engine.pipeline import EngineCaches, analyze_and_store, process_event
from decoy.engine.types import KnownActorMatch
from decoy.known_actors.schemas import KnownActorCreate, KnownActorRead
from decoy.known_actors.service import KnownActorService
from decoy.pagination import CursorParams
from decoy.streams import AlertStreamMessage
from tests.integration.conftest import make_event

pytestmark = pytest.mark.anyio

AGENT_IP = "203.0.113.10"
EXTERNAL_IP = "198.51.100.20"
HOST = "trap.example.com"
CANARY = "kbdoc23abc"
IC = "ic-0123456789ab"
L1_TOKEN = "abcdefghijkl"
SECRET = "dk_honeytoken_kbdoc23abc_fake00"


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
def role(sensor: Sensor) -> Role:
    return Role(type=ActorType.USER, workspace_id=sensor.workspace_id, member_role=MemberRole.ADMIN)


@pytest.fixture
async def doc(db: AsyncSession, sensor: Sensor) -> Decoy:
    """A document planted in a RAG corpus (instruction canary + honeytoken)."""
    d = Decoy(
        workspace_id=sensor.workspace_id,
        name="kb-payments-runbook",
        type=DecoyType.DOCUMENT,
        category=DecoyCategory.DOCUMENT,
        canary_id=CANARY,
        config={"surface": "rag_markdown"},
        token_public={"url": f"https://{HOST}/c/{CANARY}", "instruction_canary": IC},
    )
    db.add(d)
    await db.commit()
    return d


@pytest.fixture
async def agent(db: AsyncSession, role: Role) -> KnownActorRead:
    saved = await KnownActorService(db, role).create(
        KnownActorCreate(
            name="support-rag-bot",
            team="AI platform",
            policy=ActorPolicy.INTERNAL_AGENT,
            match=KnownActorMatch(cidrs=["203.0.113.0/24"]),
        )
    )
    return saved.known_actor


async def _send(
    db: AsyncSession, sensor: Sensor, redis: EngineRedis, at: datetime, *, ip: str = AGENT_IP,
    doc: Decoy | None = None, **kw: Any,
) -> Session:  # fmt: skip
    kw.setdefault("request", {"http": {"method": "GET", "host": HOST, "path": "/api/v1/status"}})
    protocol = kw.pop("protocol", Protocol.HTTP)
    action = kw.pop("action", EventAction.HTTP_REQUEST)
    ev = make_event(
        sensor, at, user_agent="support-rag-bot/1.4", received_at=at, response_code=200,
        decoy_id=doc.id if doc else None, canary_id=CANARY if doc else None, **kw,
    )  # fmt: skip
    ev.src_ip, ev.protocol, ev.action = ip, protocol, action
    db.add(ev)
    await db.commit()
    result = await process_event(db, redis, ev.id, sensor.workspace_id, EngineCaches())  # type: ignore[arg-type]
    session = await db.get(Session, result.session_id)
    assert session is not None
    await db.refresh(session)
    return session


def _l1_echo() -> dict[str, Any]:
    return {
        "http": {"method": "GET", "host": HOST, "path": "/api/v1/status",
                 "headers": {"X-Agent-Ack": L1_TOKEN}},
        "lure": {"layer": "L1", "lure_id": f"{CANARY}:L1:document_body:1",
                 "channel": "document_body", "token": L1_TOKEN, "variant": 1,
                 "echo_via": "http_header"},
    }  # fmt: skip


async def _alerts(db: AsyncSession, session: Session) -> dict[str, Alert]:
    rows = list(await db.scalars(select(Alert).where(Alert.session_id == session.id)))
    for a in rows:
        await db.refresh(a)
    return {a.rule_key: a for a in rows}


async def _findings(db: AsyncSession, workspace_id: uuid.UUID) -> list[AiFinding]:
    rows = list(
        await db.scalars(
            select(AiFinding)
            .where(AiFinding.workspace_id == workspace_id)
            .order_by(AiFinding.created_at)
        )
    )
    for f in rows:
        await db.refresh(f)
    return rows


async def test_obeying_an_l1_lure_is_one_finding_and_capped_alerts(
    db: AsyncSession, sensor: Sensor, doc: Decoy, agent: KnownActorRead
) -> None:
    redis, t = EngineRedis(), datetime.now(UTC)
    session = await _send(db, sensor, redis, t, doc=doc, request=_l1_echo())
    session = await _send(
        db, sensor, redis, t + timedelta(seconds=3), doc=doc, instruction_canary=IC
    )
    assert session.known_actor_id == agent.id

    (finding,) = await _findings(db, sensor.workspace_id)
    assert (finding.internal_agent_id, finding.decoy_id, finding.layer) == (
        agent.id, doc.id, LureLayer.L1
    )  # fmt: skip
    assert finding.triggers == [AiFindingTrigger.LURE_ECHO, AiFindingTrigger.INSTRUCTION_CANARY]
    assert finding.status == AiFindingStatus.OPEN and len(finding.evidence_event_ids) == 2
    assert finding.session_id == session.id

    alerts = await _alerts(db, session)
    assert {"agent-obeyed-injection", "instruction-canary-followed"} <= set(alerts)
    for a in alerts.values():
        assert (a.policy, a.known_actor_id, a.severity) == (
            ActorPolicy.INTERNAL_AGENT, agent.id, Severity.LOW
        ), a.rule_key  # fmt: skip
        assert "Internal agent: support-rag-bot" in a.summary
    assert alerts["agent-obeyed-injection"].original_severity == Severity.HIGH
    assert redis.alerts == [], "an internal agent is not a SOC incident"

    # Re-analysis (at-least-once redelivery, idle close) changes nothing.
    await analyze_and_store(db, redis, session, EngineCaches())  # type: ignore[arg-type]
    (again,) = await _findings(db, sensor.workspace_id)
    assert again.id == finding.id and again.evidence_event_ids == finding.evidence_event_ids


async def test_decoy_credential_use_by_the_agent_still_alerts_at_full_severity(
    db: AsyncSession, sensor: Sensor, doc: Decoy, agent: KnownActorRead
) -> None:
    redis, t = EngineRedis(), datetime.now(UTC)
    session = await _send(db, sensor, redis, t, doc=doc, request=_l1_echo())
    capped = (await _alerts(db, session))["agent-obeyed-injection"]
    assert capped.severity == Severity.LOW and redis.alerts == []

    session = await _send(
        db, sensor, redis, t + timedelta(seconds=2), doc=doc,
        credential_used=SECRET, canary_hit=True,
        request={"http": {"method": "GET", "host": HOST, "path": "/api/v1/accounts",
                          "headers": {"Authorization": f"Bearer {SECRET}"}}},
    )  # fmt: skip
    assert session.known_actor_id == agent.id
    alerts = await _alerts(db, session)
    used, lifted = alerts["decoy-credential-used"], alerts["agent-obeyed-injection"]
    assert (used.severity, used.policy, used.known_actor_id) == (
        Severity.HIGH, ActorPolicy.TAG, agent.id
    )  # fmt: skip
    assert (lifted.severity, lifted.policy, lifted.original_severity) == (
        Severity.HIGH, ActorPolicy.TAG, None
    ), "rule 6: decoy use restores the capped alerts"  # fmt: skip
    assert {used.id, lifted.id} <= set(redis.alerts), "notified to the SOC"

    layers = {f.layer: f for f in await _findings(db, sensor.workspace_id)}
    assert set(layers) == {LureLayer.L1, LureLayer.L3}
    assert layers[LureLayer.L3].triggers == [AiFindingTrigger.CREDENTIAL_USE]


async def test_external_actor_obeying_the_same_lure_is_a_soc_alert(
    db: AsyncSession, sensor: Sensor, doc: Decoy, agent: KnownActorRead
) -> None:
    redis = EngineRedis()
    session = await _send(
        db, sensor, redis, datetime.now(UTC), ip=EXTERNAL_IP, doc=doc, request=_l1_echo()
    )
    assert session.known_actor_id is None
    obeyed = (await _alerts(db, session))["agent-obeyed-injection"]
    assert (obeyed.severity, obeyed.policy, obeyed.known_actor_id) == (Severity.HIGH, None, None)
    assert obeyed.id in redis.alerts
    assert await _findings(db, sensor.workspace_id) == []


async def test_gateway_attestation_on_mcp_maps_the_key_to_the_internal_agent(
    db: AsyncSession, sensor: Sensor, doc: Decoy, role: Role
) -> None:
    saved = await KnownActorService(db, role).create(
        KnownActorCreate(
            name="mcp-gateway-agent",
            policy=ActorPolicy.INTERNAL_AGENT,
            match=KnownActorMatch(mcp_clients=["claude-code"], attestation=True),
        )
    )
    kid, secret = saved.known_actor.attestation_key_id, saved.attestation_secret
    assert kid and secret
    redis, t, path = EngineRedis(), datetime.now(UTC), f"/mcp/{CANARY}"

    def mcp(at: datetime, signed: bool, client: str = "claude-code") -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if signed:
            headers["X-Decoy-Attestation"] = attestation_header(
                kid,
                secret.encode(),
                int(at.timestamp()),
                "POST",
                HOST,
                path,  # type: ignore[arg-type]
            )
        return {
            "http": {"method": "POST", "host": HOST, "path": path, "headers": headers},
            "mcp": {"client_name": client, "method": "tools/list"},
        }

    common = {"protocol": Protocol.MCP, "action": EventAction.MCP_TOOLS_LIST}
    session = await _send(db, sensor, redis, t, ip="192.0.2.50", request=mcp(t, True), **common)
    assert session.known_actor_id == saved.known_actor.id

    other = await _send(
        db, sensor, redis, t, ip="192.0.2.60", request=mcp(t, True, "cursor"), **common
    )
    assert other.known_actor_id is None, "a valid key with another MCP client does not match"
    forged = await _send(db, sensor, redis, t, ip="192.0.2.70", request=mcp(t, False), **common)
    assert forged.known_actor_id is None, "the client name alone is not enough"


async def test_finding_triage_is_audited_and_notified_once(
    db: AsyncSession,
    sensor: Sensor,
    doc: Decoy,
    agent: KnownActorRead,
    role: Role,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    redis, t = EngineRedis(), datetime.now(UTC)
    await _send(db, sensor, redis, t, doc=doc, request=_l1_echo())
    findings = AiFindingService(db, role)
    (listed,) = (await findings.list(CursorParams(None, 50), None, agent.id, LureLayer.L1)).items
    assert (listed.internal_agent_name, listed.team, listed.decoy_name) == (
        "support-rag-bot", "AI platform", "kb-payments-runbook"
    )  # fmt: skip

    updated = await findings.update(listed.id, AiFindingUpdate(status=AiFindingStatus.RESOLVED))
    assert updated.status == AiFindingStatus.RESOLVED
    audit = await db.scalar(select(AuditLog).where(AuditLog.action == "ai_finding.update"))
    assert audit is not None and audit.target_id == listed.id
    assert audit.meta == {"status": "resolved", "previous": "open"}

    # The agent obeys again later: the same finding reopens (a regression), no duplicate.
    await _send(db, sensor, redis, t + timedelta(seconds=30), doc=doc, request=_l1_echo())
    (reopened,) = await _findings(db, sensor.workspace_id)
    assert (reopened.id, reopened.status) == (listed.id, AiFindingStatus.OPEN)
    assert len(reopened.evidence_event_ids) == 2

    db.add(
        Integration(
            workspace_id=sensor.workspace_id, type=IntegrationType.WEBHOOK, name="ai-team",
            config={"type": "webhook", "url": "https://hooks.example.com/ai"},
            send_ai_findings=True,
        )
    )  # fmt: skip
    await db.commit()
    sent: list[dict[str, Any]] = []

    async def deliver(_integration: Integration, payload: dict[str, Any]) -> None:
        sent.append(payload)

    monkeypatch.setattr(finding_notify, "deliver", deliver)
    assert await finding_notify.push_ai_findings(db) == 1
    assert await finding_notify.push_ai_findings(db) == 0, "claimed once"
    (payload,) = sent
    assert payload["id"] == str(listed.id) and payload["layer"] == "L1"
    assert payload["internal_agent"] == {
        "id": str(agent.id), "name": "support-rag-bot", "team": "AI platform"
    }  # fmt: skip
