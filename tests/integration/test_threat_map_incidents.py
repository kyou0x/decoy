# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Threat map aggregation and incident composition on Postgres."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import (
    ActorType,
    AlertSource,
    AlertStatus,
    Classification,
    DecoyCategory,
    DecoyType,
    EventAction,
    IocType,
    MemberRole,
    Protocol,
    SessionStatus,
    Severity,
)
from decoy.db.models import (
    Alert,
    ConnectorInstance,
    Decoy,
    Event,
    Ioc,
    IocEnrichment,
    Operation,
    Organization,
    Sensor,
    Session,
    Workspace,
)
from decoy.incidents.schemas import IncidentKind, IncidentStatus
from decoy.incidents.service import IncidentService
from decoy.pagination import CursorParams, decode_cursor
from decoy.threat_map.countries import COUNTRIES
from decoy.threat_map.service import ThreatMapService

pytestmark = pytest.mark.anyio
NOW = datetime.now(UTC)
PAGE = CursorParams(limit=50, cursor=None)


def _event(sensor: Sensor, at: datetime, **kw: Any) -> Event:
    kw.setdefault("src_ip", "203.0.113.10")
    return Event(id=uuid.uuid4(), workspace_id=sensor.workspace_id, sensor_id=sensor.id,
                 occurred_at=at, protocol=Protocol.HTTP, action=EventAction.HTTP_REQUEST,
                 **kw)  # fmt: skip


def _role(ws: uuid.UUID) -> Role:
    return Role(type=ActorType.USER, workspace_id=ws, member_role=MemberRole.VIEWER)


def _hit(tid: str, name: str, at: datetime, count: int = 1) -> dict[str, Any]:
    return {
        "technique_id": tid,
        "name": name,
        "framework": "attack",
        "source": "action",
        "first_seen_at": at.isoformat(),
        "last_seen_at": at.isoformat(),
        "count": count,
    }


@dataclass
class World:
    sensor: Sensor
    other: Sensor
    api: Decoy
    ssh: Decoy
    op: Operation
    s1: Session  # in op, ai_agent, active, NL by event fingerprint
    s5: Session  # in op, closed, no geo
    s2: Session  # US by GeoIP enrichment, only a false-positive high alert
    s3: Session  # BR by enrichment (invalid fingerprint), orphan high alerts -> alert_group
    s4: Session  # 3 days old, DE
    other_op: Operation


async def _session(db: AsyncSession, sensor: Sensor, ip: str, at: datetime, **kw: Any) -> Session:
    s = Session(
        workspace_id=sensor.workspace_id,
        actor_key=f"ip:{ip}",
        first_seen_at=at - timedelta(minutes=5),
        last_seen_at=at,
        src_ips=[ip],
        **kw,
    )
    db.add(s)
    await db.flush()
    return s


def _alert(s: Session, title: str, sev: Severity, st: AlertStatus = AlertStatus.OPEN) -> Alert:
    return Alert(
        workspace_id=s.workspace_id,
        session_id=s.id,
        rule_key=title.lower().replace(" ", "_"),
        source=AlertSource.RULE,
        dedup_key=f"{s.id}:{title}",
        title=title,
        severity=sev,
        status=st,
        techniques=[],
        event_ids=[],
    )


@pytest.fixture
async def world(db: AsyncSession, sensor: Sensor) -> World:
    ws = sensor.workspace_id
    api = Decoy(workspace_id=ws, name="api.example.com", type=DecoyType.API_TOKEN,
                category=DecoyCategory.CREDENTIAL, canary_id="apicanary0")  # fmt: skip
    ssh = Decoy(workspace_id=ws, name="bastion.example.com", type=DecoyType.URL_CANARY,
                category=DecoyCategory.CANARY, canary_id="sshcanary0")  # fmt: skip
    db.add_all([api, ssh])
    op = Operation(workspace_id=ws, first_seen_at=NOW - timedelta(hours=6),
                   last_seen_at=NOW - timedelta(minutes=50), session_count=2,
                   src_ips=["203.0.113.10", "203.0.113.11"], techniques=["T1595", "T1552"],
                   max_malicious=90, evidence=[])  # fmt: skip
    db.add(op)
    await db.flush()
    t1 = NOW - timedelta(minutes=50)
    s1 = await _session(
        db, sensor, "203.0.113.10", t1,
        classification=Classification.AI_AGENT, status=SessionStatus.ACTIVE,
        scores={"malicious": 90, "ai_agent": 95}, event_count=3, decoy_ids=[api.id],
        techniques=[_hit("T1595", "Active Scanning", t1, 2)], operation_id=op.id,
        score_explanations={}, scoring_version="v-test",
    )  # fmt: skip
    t5 = NOW - timedelta(hours=5)
    s5 = await _session(
        db, sensor, "203.0.113.11", t5,
        classification=Classification.AI_AGENT, status=SessionStatus.CLOSED,
        scores={"malicious": 70, "lateral_movement": 60}, event_count=1, decoy_ids=[ssh.id],
        techniques=[_hit("T1595", "Active Scanning", t5, 3),
                    _hit("T1552", "Unsecured Credentials", t5)],
        operation_id=op.id,
        narrative_details={"objective_hypothesis": "Harvest keys", "narrative": "It scanned.",
                           "confidence": 0.7, "recommended_actions": ["Rotate"],
                           "model": "test", "generated_at": t5.isoformat()},
    )  # fmt: skip
    s2 = await _session(
        db, sensor, "198.51.100.7", NOW - timedelta(hours=2),
        classification=Classification.SCRIPT, status=SessionStatus.CLOSED,
        scores={"malicious": 40}, event_count=2, decoy_ids=[api.id],
    )  # fmt: skip
    t3 = NOW - timedelta(hours=3)
    s3 = await _session(
        db, sensor, "192.0.2.5", t3,
        classification=Classification.HUMAN, status=SessionStatus.CLOSED,
        scores={"malicious": 75}, event_count=1, decoy_ids=[ssh.id],
        techniques=[_hit("T1021", "Remote Services", t3)],
    )  # fmt: skip
    s4 = await _session(
        db, sensor, "203.0.113.99", NOW - timedelta(days=3),
        classification=Classification.SCRIPT, status=SessionStatus.CLOSED, event_count=1,
    )  # fmt: skip

    ev = [
        _event(sensor, t1 - timedelta(minutes=2), session_id=s1.id, decoy_id=api.id,
                   fingerprint={"country": "NL"}),
        _event(sensor, t1 - timedelta(minutes=1), session_id=s1.id, decoy_id=api.id,
                   fingerprint={"country": "nl"}),
        _event(sensor, t1, session_id=s1.id, decoy_id=api.id),
        # Not sessionized yet: counts as an event of the origin, not as a session.
        _event(sensor, NOW - timedelta(minutes=30), decoy_id=api.id),
        _event(sensor, t5, session_id=s5.id, decoy_id=ssh.id, src_ip="203.0.113.11"),
        _event(sensor, NOW - timedelta(hours=2), session_id=s2.id, decoy_id=api.id,
                   src_ip="198.51.100.7"),
        _event(sensor, NOW - timedelta(hours=2, minutes=1), session_id=s2.id,
                   decoy_id=api.id, src_ip="198.51.100.7"),
        _event(sensor, t3, session_id=s3.id, decoy_id=ssh.id, src_ip="192.0.2.5",
                   fingerprint={"country": "not-a-code"}),
        _event(sensor, NOW - timedelta(days=3), session_id=s4.id, src_ip="203.0.113.99",
                   fingerprint={"country": "DE"}),
    ]  # fmt: skip
    db.add_all(ev)

    geo = ConnectorInstance(workspace_id=ws, kind="geoip", name="geo", config={})
    db.add(geo)
    await db.flush()
    for ip, cc in (("198.51.100.7", "US"), ("203.0.113.10", "FR"), ("192.0.2.5", "br")):
        # 203.0.113.10 also has an enrichment, but its event fingerprint wins; 192.0.2.5
        # has an invalid fingerprint code, so its enrichment applies.
        db.add(IocEnrichment(workspace_id=ws, connector_id=geo.id, ioc_type=IocType.IPV4,
                             value=ip, result={"data": {"country": cc}}, fetched_at=NOW,
                             expires_at=NOW + timedelta(days=7)))  # fmt: skip
    db.add_all([
        _alert(s1, "Instruction canary followed", Severity.CRITICAL),
        _alert(s1, "Burst", Severity.LOW),
        _alert(s2, "Credential stuffing", Severity.HIGH, AlertStatus.FALSE_POSITIVE),
        _alert(s2, "Path brute force", Severity.MEDIUM),
        _alert(s3, "Port scan", Severity.HIGH),
        _alert(s3, "Decoy SSH login", Severity.CRITICAL, AlertStatus.RESOLVED),
        Ioc(workspace_id=ws, type=IocType.IPV4, value="203.0.113.10", first_seen_at=t1,
            last_seen_at=t1, confidence=80, valid_until=NOW + timedelta(days=30)),
        Ioc(workspace_id=ws, type=IocType.USER_AGENT, value="agent/1", first_seen_at=t5,
            last_seen_at=t5, confidence=40, session_id=s5.id,
            valid_until=NOW + timedelta(days=30)),
        Ioc(workspace_id=ws, type=IocType.IPV4, value="192.0.2.200", first_seen_at=t5,
            last_seen_at=t5, confidence=40, valid_until=NOW + timedelta(days=30)),
    ])  # fmt: skip

    # A second workspace with activity from the same address and its own operation.
    org = Organization(name="Other", slug=f"other-{uuid.uuid4().hex[:6]}")
    db.add(org)
    await db.flush()
    ows = Workspace(organization_id=org.id, name="Other", slug="other")
    db.add(ows)
    await db.flush()
    other = Sensor(workspace_id=ows.id, name="trap-2", kind=sensor.kind,
                   hashed_token=uuid.uuid4().hex)  # fmt: skip
    other_op = Operation(workspace_id=ows.id, first_seen_at=NOW - timedelta(hours=1),
                         last_seen_at=NOW - timedelta(minutes=1), session_count=1,
                         src_ips=["203.0.113.10"], techniques=[], max_malicious=99,
                         evidence=[])  # fmt: skip
    db.add_all([other, other_op])
    await db.flush()
    os1 = await _session(db, other, "203.0.113.10", NOW - timedelta(minutes=1),
                         classification=Classification.HUMAN, status=SessionStatus.ACTIVE,
                         scores={"malicious": 99}, operation_id=other_op.id)  # fmt: skip
    db.add(_event(other, NOW - timedelta(minutes=1), session_id=os1.id,
                      fingerprint={"country": "JP"}))  # fmt: skip
    db.add(_alert(os1, "Other critical", Severity.CRITICAL))
    await db.commit()
    return World(sensor, other, api, ssh, op, s1, s5, s2, s3, s4, other_op)


async def test_threat_map_aggregates_by_country(db: AsyncSession, world: World) -> None:
    tm = await ThreatMapService(db, _role(world.sensor.workspace_id)).get(None)

    # The service clamps to its own clock; NOW is module-import time and drifts in long runs.
    assert tm.since == pytest.approx(
        datetime.now(UTC) - timedelta(hours=24), abs=timedelta(minutes=1)
    )
    t = tm.totals
    assert (t.events, t.sessions, t.live_sessions, t.src_ips, t.countries, t.unknown_events) == (
        8, 4, 1, 4, 3, 1,
    )  # fmt: skip
    assert [o.country for o in tm.origins] == ["NL", "US", "BR", None]
    assert tm.origin_count == 4
    nl, us, br, unknown = tm.origins
    name, lat, lng = COUNTRIES["NL"]
    assert (nl.country_name, nl.lat, nl.lng) == (name, lat, lng)
    assert (nl.events, nl.sessions, nl.live_sessions, nl.src_ips) == (4, 1, 1, ["203.0.113.10"])
    assert nl.by_classification == {Classification.AI_AGENT: 1}
    assert nl.by_severity == {Severity.CRITICAL: 1}
    assert nl.max_score == 90
    assert [(x.technique_id, x.name, x.sessions) for x in nl.techniques] == [
        ("T1595", "Active Scanning", 1)
    ]
    assert [(d.name, d.events, d.sessions) for d in nl.decoys] == [("api.example.com", 4, 1)]
    # Country from the GeoIP enrichment; the false-positive high alert does not count.
    assert (us.events, us.sessions, us.max_score) == (2, 1, 40)
    assert us.by_severity == {Severity.MEDIUM: 1}
    assert us.by_classification == {Classification.SCRIPT: 1}
    assert (br.events, br.src_ips, br.by_classification) == (
        1, ["192.0.2.5"], {Classification.HUMAN: 1},
    )  # fmt: skip
    assert br.by_severity == {Severity.CRITICAL: 1}, "a resolved alert still counts"
    # Unresolved (no fingerprint, no enrichment) stays unknown.
    assert (unknown.country, unknown.country_name, unknown.lat, unknown.lng) == (
        None, None, None, None,
    )  # fmt: skip
    assert (unknown.src_ips, unknown.by_severity) == (["203.0.113.11"], {})
    assert unknown.by_classification == {Classification.AI_AGENT: 1}

    assert tm.by_classification == {
        Classification.AI_AGENT: 2,
        Classification.SCRIPT: 1,
        Classification.HUMAN: 1,
    }
    assert [(x.technique_id, x.sessions) for x in tm.techniques] == [
        ("T1595", 2), ("T1021", 1), ("T1552", 1),
    ]  # fmt: skip
    assert [(d.name, d.events, d.sessions) for d in tm.decoys] == [
        ("api.example.com", 6, 2), ("bastion.example.com", 2, 2),
    ]  # fmt: skip
    assert [r.session_id for r in tm.recent] == [world.s1.id, world.s2.id, world.s3.id, world.s5.id]
    r1 = tm.recent[0]
    assert (r1.country, r1.live, r1.severity, r1.decoy_name, r1.operation_id) == (
        "NL", True, Severity.CRITICAL, "api.example.com", world.op.id,
    )  # fmt: skip
    assert "JP" not in {o.country for o in tm.origins}, "other workspace leaked"


async def test_threat_map_since_window_and_isolation(db: AsyncSession, world: World) -> None:
    svc = ThreatMapService(db, _role(world.sensor.workspace_id))
    wide = await svc.get(NOW - timedelta(days=4))
    assert "DE" in {o.country for o in wide.origins}
    assert wide.totals.events == 9
    narrow = await svc.get(NOW - timedelta(minutes=55))
    assert [o.country for o in narrow.origins] == ["NL"]
    assert (narrow.totals.events, narrow.totals.sessions) == (4, 1)
    clamped = await svc.get(NOW - timedelta(days=100))
    assert clamped.since == pytest.approx(
        datetime.now(UTC) - timedelta(days=30), abs=timedelta(minutes=1)
    )

    other = await ThreatMapService(db, _role(world.other.workspace_id)).get(None)
    assert [(o.country, o.events, o.sessions) for o in other.origins] == [("JP", 1, 1)]
    assert other.decoys == [] and other.recent[0].score == 99


async def test_incidents_from_operations_and_orphan_alert_groups(
    db: AsyncSession, world: World
) -> None:
    svc = IncidentService(db, _role(world.sensor.workspace_id))
    page = await svc.list_incidents(PAGE, since=None, kind=None)
    # s2 has only a false-positive high alert and a medium one: not an incident. s1 has a
    # critical alert but belongs to the operation.
    assert [(i.id, i.kind) for i in page.items] == [
        (world.op.id, IncidentKind.OPERATION),
        (world.s3.id, IncidentKind.ALERT_GROUP),
    ]
    op, grp = page.items
    assert op.label == f"OP-{world.op.id.hex[-6:].upper()}"
    assert op.title == "AI agent operation across 2 sessions"
    assert (op.severity, op.status, op.classification, op.score) == (
        Severity.CRITICAL, IncidentStatus.ACTIVE, Classification.AI_AGENT, 90,
    )  # fmt: skip
    assert (op.session_count, op.event_count, op.decoy_count) == (2, 4, 2)
    assert (op.alert_count, op.open_alert_count) == (2, 2)
    assert op.techniques == ["T1595", "T1552"]

    assert grp.label == f"INC-{world.s3.id.hex[-6:].upper()}"
    assert grp.title == "Decoy SSH login", "highest-severity alert names the group"
    assert (grp.severity, grp.status, grp.classification, grp.score) == (
        Severity.CRITICAL, IncidentStatus.CLOSED, Classification.HUMAN, 75,
    )  # fmt: skip
    assert (grp.alert_count, grp.open_alert_count, grp.src_ips, grp.techniques) == (
        2, 1, ["192.0.2.5"], ["T1021"],
    )  # fmt: skip

    # since, kind filters and keyset pagination
    recent = await svc.list_incidents(PAGE, since=NOW - timedelta(hours=1), kind=None)
    assert [i.id for i in recent.items] == [world.op.id]
    only = await svc.list_incidents(PAGE, since=None, kind=IncidentKind.ALERT_GROUP)
    assert [i.id for i in only.items] == [world.s3.id]
    first = await svc.list_incidents(CursorParams(limit=1, cursor=None), since=None, kind=None)
    assert [i.id for i in first.items] == [world.op.id] and first.next_cursor
    second = await svc.list_incidents(
        CursorParams(limit=1, cursor=decode_cursor(first.next_cursor)), since=None, kind=None
    )
    assert [i.id for i in second.items] == [world.s3.id] and second.next_cursor is None


async def test_incident_detail_composition(db: AsyncSession, world: World) -> None:
    svc = IncidentService(db, _role(world.sensor.workspace_id))
    d = await svc.get(world.op.id)
    assert d.kind is IncidentKind.OPERATION and d.operation_id == world.op.id
    assert [s.id for s in d.sessions] == [world.s5.id, world.s1.id], "earliest first"
    assert d.lead_session_id == world.s1.id and d.scoring_version == "v-test"
    assert (d.scores.malicious, d.scores.ai_agent, d.scores.lateral_movement) == (90, 95, 60)
    assert d.narrative is not None and d.narrative.objective_hypothesis == "Harvest keys"
    assert d.narrative_session_id == world.s5.id
    merged = {(t.technique_id, t.count) for t in d.techniques_detail}
    assert merged == {("T1595", 5), ("T1552", 1)}
    assert {a.title for a in d.alerts} == {"Burst", "Instruction canary followed"}
    assert len(d.events) == 4 and all(e.session_id in {world.s1.id, world.s5.id} for e in d.events)
    assert [e.occurred_at for e in d.events] == sorted(e.occurred_at for e in d.events)
    assert [x.name for x in d.decoys] == ["api.example.com", "bastion.example.com"]
    assert {(i.type, i.value) for i in d.iocs} == {
        (IocType.IPV4, "203.0.113.10"),
        (IocType.USER_AGENT, "agent/1"),
    }
    assert [(o.country, o.src_ips) for o in d.origins] == [
        ("NL", ["203.0.113.10"]),
        (None, ["203.0.113.11"]),
    ]
    assert d.origins[0].country_name == COUNTRIES["NL"][0]
    kinds = {n.kind.value for n in d.graph.nodes}
    assert {"decoy", "src_ip"} <= kinds

    g = await svc.get(world.s3.id)
    assert g.kind is IncidentKind.ALERT_GROUP and g.operation_id is None
    assert [s.id for s in g.sessions] == [world.s3.id]
    assert {a.title for a in g.alerts} == {"Port scan", "Decoy SSH login"}
    assert g.narrative is None and g.evidence == []
    assert [(o.country, o.src_ips) for o in g.origins] == [("BR", ["192.0.2.5"])]

    for missing in (world.s1.id, world.s2.id, world.other_op.id, uuid.uuid4()):
        with pytest.raises(HTTPException) as exc:
            await svc.get(missing)
        assert exc.value.status_code == 404
    others = await IncidentService(db, _role(world.other.workspace_id)).list_incidents(
        PAGE, since=None, kind=None
    )
    assert [i.id for i in others.items] == [world.other_op.id]
