# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Victor Guedes De Lima and the Decoy contributors
"""Privacy end to end: retention classes, legal hold, erasure, ingest and read pseudonyms."""

import csv
import io
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from decoy.auth.types import Role
from decoy.db.enums import (
    ActorPolicy,
    ActorType,
    AlertSource,
    AlertStatus,
    EventAction,
    IocExportFormat,
    IocType,
    MemberRole,
    Protocol,
    SessionStatus,
    Severity,
)
from decoy.db.models import (
    Alert,
    AuditLog,
    Event,
    Ioc,
    KnownActor,
    Operation,
    Sensor,
    Session,
    Workspace,
)
from decoy.db.partitions import create_month_partition, maintain_event_partitions, month_start
from decoy.events.schemas import EventRead
from decoy.ingest.schemas import EventBatch, EventIn, EventSource, SshDetails
from decoy.ingest.service import ingest_events
from decoy.iocs.service import IocFilter, IocService
from decoy.privacy.pseudonym import IP_PREFIX, REDACTED, USER_PREFIX
from decoy.privacy.retention import held_workspace_ids, purge_expired
from decoy.privacy.schemas import ErasureRequest
from decoy.privacy.service import PrivacyService, pseudonymizer, redact
from decoy.privacy.types import (
    EMPLOYEE_RECOMMENDED,
    ErasureSubjectKind,
    PrivacySettings,
    PseudonymizeMode,
    RetentionPolicy,
)
from decoy.streams import event_partition
from tests.integration.conftest import FakeRedis

pytestmark = pytest.mark.anyio

INTERNAL = "198.51.100.0/24"
EMPLOYEE_IP = "198.51.100.23"
ATTACKER_IP = "203.0.113.9"
NOW = datetime.now(UTC)


@pytest.fixture(autouse=True)
def pseudonym_key(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("DECOY__PSEUDONYM_KEY", "test-pseudonym-key")
    yield


def _role(ws: uuid.UUID, member: MemberRole = MemberRole.ADMIN) -> Role:
    return Role(type=ActorType.USER, user_id=uuid.uuid4(), workspace_id=ws, member_role=member)


async def _settings(db: AsyncSession, ws_id: uuid.UUID, **kw: Any) -> PrivacySettings:
    ws = await db.get(Workspace, ws_id)
    assert ws is not None
    s = PrivacySettings(internal_cidrs=[INTERNAL], **kw)
    ws.privacy_settings = s.model_dump(mode="json")
    await db.commit()
    return s


def _event(
    ws: uuid.UUID, at: datetime, ip: str, session: Session | None = None, **kw: Any
) -> Event:
    return Event(
        id=uuid.uuid4(), workspace_id=ws, occurred_at=at, protocol=Protocol.HTTP,
        action=EventAction.HTTP_REQUEST, src_ip=ip, session_id=session.id if session else None,
        **kw,
    )  # fmt: skip


def _session(ws: uuid.UUID, last_seen: datetime, ips: list[str], **kw: Any) -> Session:
    return Session(
        id=uuid.uuid4(), workspace_id=ws, actor_key=uuid.uuid4().hex, first_seen_at=last_seen,
        last_seen_at=last_seen, status=SessionStatus.CLOSED, src_ips=ips, **kw,
    )  # fmt: skip


def _alert(ws: uuid.UUID, s: Session, at: datetime, st: AlertStatus) -> Alert:
    return Alert(
        workspace_id=ws, session_id=s.id, rule_key="r", source=AlertSource.RULE,
        dedup_key=f"{s.id}:r", title="t", severity=Severity.HIGH, status=st, created_at=at,
    )  # fmt: skip


async def _ids(db: AsyncSession, model: Any) -> set[uuid.UUID]:
    return set(await db.scalars(select(model.id)))


async def test_retention_purges_each_class_and_keeps_investigations(
    db: AsyncSession, sensor: Sensor
) -> None:
    ws = sensor.workspace_id
    await _settings(db, ws, standard=RetentionPolicy(events_days=60), employee=EMPLOYEE_RECOMMENDED)
    old, mid, fresh = NOW - timedelta(days=100), NOW - timedelta(days=40), NOW - timedelta(days=5)
    actor = KnownActor(
        workspace_id=ws, name="scanner", policy=ActorPolicy.TAG, match={"cidrs": [ATTACKER_IP]}
    )
    db.add(actor)
    await db.flush()
    emp_done = _session(ws, old, [EMPLOYEE_IP])
    emp_open = _session(ws, old, [EMPLOYEE_IP])
    attacker = _session(ws, old, [ATTACKER_IP])
    known = _session(ws, old, [ATTACKER_IP], known_actor_id=actor.id)
    mixed = _session(ws, old, [EMPLOYEE_IP, ATTACKER_IP])  # not only internal: standard
    db.add_all([emp_done, emp_open, attacker, known, mixed])
    await db.flush()
    keep_events = [
        _event(ws, old, EMPLOYEE_IP, emp_open),
        _event(ws, fresh, EMPLOYEE_IP),
        _event(ws, mid, ATTACKER_IP, attacker),  # standard events kept 60 days
    ]
    gone_events = [
        _event(ws, old, EMPLOYEE_IP, emp_done),
        _event(ws, old, ATTACKER_IP, known),
        _event(ws, mid, EMPLOYEE_IP),  # employee events: 30 days
        _event(ws, old, ATTACKER_IP, attacker),  # standard events: 60 days
        _event(ws, old, "garbage-not-an-ip"),  # malformed source: never cast, standard class
    ]
    db.add_all(keep_events + gone_events)
    open_alert = _alert(ws, emp_open, old, AlertStatus.OPEN)
    done_alert = _alert(ws, emp_done, old, AlertStatus.RESOLVED)
    attacker_alert = _alert(ws, attacker, old, AlertStatus.RESOLVED)
    db.add_all([open_alert, done_alert, attacker_alert])
    await db.commit()

    (result,) = await purge_expired(db)

    assert await _ids(db, Session) == {emp_open.id, attacker.id, mixed.id}
    assert await _ids(db, Event) == {e.id for e in keep_events}
    assert await _ids(db, Alert) == {open_alert.id, attacker_alert.id}
    assert result.counts["employee.sessions"] == 2
    audit = await db.scalar(select(AuditLog).where(AuditLog.action == "privacy.retention_purge"))
    assert audit is not None and audit.workspace_id == ws and audit.meta == result.counts

    # Closing the investigation releases the session to its class.
    alert = await db.get(Alert, open_alert.id)
    assert alert is not None
    alert.status = AlertStatus.RESOLVED
    await db.commit()
    await purge_expired(db)
    assert await _ids(db, Session) == {attacker.id, mixed.id}


async def test_legal_hold_suspends_purge_partition_drop_and_erasure(
    db: AsyncSession, sensor: Sensor
) -> None:
    ws = sensor.workspace_id
    await _settings(db, ws, legal_hold=True, legal_hold_reason="CASE-1")
    ws_row = await db.get(Workspace, ws)
    assert ws_row is not None
    other = Workspace(organization_id=ws_row.organization_id, name="Other", slug="other")
    db.add(other)
    await db.flush()
    old = NOW - timedelta(days=400)
    held_ev, other_ev = _event(ws, old, EMPLOYEE_IP), _event(other.id, old, EMPLOYEE_IP)
    db.add_all([held_ev, other_ev])
    await db.commit()
    await create_month_partition(db, month_start(old.date()))
    await db.commit()

    (held_result, other_result) = sorted(
        await purge_expired(db), key=lambda r: r.workspace_id != ws
    )
    assert held_result.skipped == "legal_hold"
    assert held_ev.id in await _ids(db, Event)

    held = await held_workspace_ids(db)
    assert held == [ws]
    result = await maintain_event_partitions(db, retention_days=365, held_workspace_ids=held)
    assert result.dropped == [] and len(result.held) == 1
    assert await _ids(db, Event) == {held_ev.id}  # other workspace's row deleted, held kept
    assert other_result.skipped is None

    svc = PrivacyService(db, _role(ws))
    with pytest.raises(HTTPException) as exc:
        await svc.erase(
            ErasureRequest(kind=ErasureSubjectKind.IP, value=EMPLOYEE_IP), dry_run=False
        )
    assert exc.value.status_code == 409
    preview = await svc.erase(
        ErasureRequest(kind=ErasureSubjectKind.IP, value=EMPLOYEE_IP), dry_run=True
    )
    assert preview.events_deleted == 1


async def test_erase_ip_removes_subject_rows_and_audits_pseudonym(
    db: AsyncSession, sensor: Sensor
) -> None:
    ws = sensor.workspace_id
    s = await _settings(db, ws)
    alias = pseudonymizer(ws, s).ip(EMPLOYEE_IP)
    emp, att = _session(ws, NOW, [EMPLOYEE_IP]), _session(ws, NOW, [ATTACKER_IP])
    db.add_all([emp, att])
    await db.flush()
    gone = [_event(ws, NOW, EMPLOYEE_IP, emp), _event(ws, NOW, alias)]  # stored pseudonym too
    kept = _event(ws, NOW, ATTACKER_IP, att)
    db.add_all([*gone, kept, _alert(ws, emp, NOW, AlertStatus.OPEN)])
    for value, t in ((EMPLOYEE_IP, IocType.IPV4), (ATTACKER_IP, IocType.IPV4)):
        db.add(
            Ioc(workspace_id=ws, type=t, value=value, first_seen_at=NOW, last_seen_at=NOW,
                confidence=40, valid_until=NOW + timedelta(days=30))
        )  # fmt: skip
    op = Operation(
        workspace_id=ws, first_seen_at=NOW, last_seen_at=NOW, src_ips=[EMPLOYEE_IP, ATTACKER_IP]
    )
    db.add(op)
    await db.commit()
    svc = PrivacyService(db, _role(ws))
    req = ErasureRequest(kind=ErasureSubjectKind.IP, value=EMPLOYEE_IP)

    preview = await svc.erase(req, dry_run=True)
    assert (preview.events_deleted, preview.sessions_deleted, preview.alerts_deleted) == (2, 1, 1)
    assert (preview.iocs_deleted, preview.operations_redacted) == (1, 1)
    assert len(await _ids(db, Event)) == 3  # preview changes nothing

    done = await svc.erase(req, dry_run=False)

    assert done.subject == alias
    assert await _ids(db, Event) == {kept.id}
    assert await _ids(db, Session) == {att.id}
    assert await db.scalar(select(func.count(Alert.id))) == 0
    assert list(await db.scalars(select(Ioc.value))) == [ATTACKER_IP]
    await db.refresh(op)
    assert op.src_ips == [ATTACKER_IP]
    audit = await db.scalar(select(AuditLog).where(AuditLog.action == "privacy.erase"))
    assert audit is not None and audit.meta["subject"] == alias
    raw = (await db.execute(text("SELECT metadata::text FROM audit_logs"))).scalars().all()
    assert not any(EMPLOYEE_IP in r for r in raw)


async def test_ingest_mode_stores_pseudonyms_and_username_erasure_finds_them(
    db: AsyncSession, sensor: Sensor, fake_redis: FakeRedis
) -> None:
    ws = sensor.workspace_id
    s = await _settings(db, ws, pseudonymize=PseudonymizeMode.INGEST)
    view = pseudonymizer(ws, s)

    def ssh(ip: str, user: str) -> EventIn:
        return EventIn(
            event_id=uuid.uuid4(), occurred_at=NOW, sensor_id=sensor.id,
            protocol=Protocol.SSH, action=EventAction.SSH_AUTH, src=EventSource(ip=ip),
            ssh=SshDetails(username=user, password="Winter2026!"),
            credential_used=f"{user}:Winter2026!",
        )  # fmt: skip

    batch = EventBatch(events=[ssh(EMPLOYEE_IP, "alice"), ssh(ATTACKER_IP, "root")])
    assert (await ingest_events(db, sensor, batch)).accepted == 2

    rows = {e.request["ssh"]["username"]: e for e in await db.scalars(select(Event))}
    emp = rows[view.username("alice")]
    assert emp.src_ip == view.ip(EMPLOYEE_IP) and emp.src_ip.startswith(IP_PREFIX)
    assert emp.request["ssh"]["password"] == REDACTED
    assert emp.credential_used == f"{view.username('alice')}:{REDACTED}"
    assert rows["root"].src_ip == ATTACKER_IP
    assert rows["root"].request["ssh"]["password"] == "Winter2026!"
    # The engine partitions by the stored (pseudonymized) address: one lane per employee.
    assert {f["partition"] for f in fake_redis.published} == {
        event_partition(ws, emp.src_ip),
        event_partition(ws, ATTACKER_IP),
    }

    done = await PrivacyService(db, _role(ws)).erase(
        ErasureRequest(kind=ErasureSubjectKind.USERNAME, value="alice"), dry_run=False
    )
    assert done.events_deleted == 1
    assert {e.src_ip for e in await db.scalars(select(Event))} == {ATTACKER_IP}


async def test_read_mode_pseudonymizes_for_non_admins_only(
    db: AsyncSession, sensor: Sensor
) -> None:
    ws = sensor.workspace_id
    s = await _settings(db, ws, pseudonymize=PseudonymizeMode.READ)
    view = pseudonymizer(ws, s)
    ev = _event(
        ws, NOW, EMPLOYEE_IP, request={"ssh": {"username": "alice", "password": "pw"}},
        credential_used="alice:pw",
    )  # fmt: skip
    db.add(ev)
    db.add(
        Ioc(workspace_id=ws, type=IocType.IPV4, value=EMPLOYEE_IP, first_seen_at=NOW,
            last_seen_at=NOW, confidence=40, valid_until=NOW + timedelta(days=30))
    )  # fmt: skip
    await db.commit()
    await db.refresh(ev)
    read = EventRead.model_validate(ev)
    viewer, admin = _role(ws, MemberRole.VIEWER), _role(ws, MemberRole.ADMIN)
    api_key = Role(type=ActorType.API_KEY, workspace_id=ws, member_role=MemberRole.ANALYST)

    shown = await redact(db, viewer, read)
    assert shown.src_ip == view.ip(EMPLOYEE_IP)
    assert shown.request.ssh is not None and shown.request.ssh.username.startswith(USER_PREFIX)
    assert shown.request.ssh.password == REDACTED
    assert (await redact(db, admin, read)).src_ip == EMPLOYEE_IP
    assert ev.src_ip == EMPLOYEE_IP  # stored as received

    for role, expected in ((api_key, view.ip(EMPLOYEE_IP)), (admin, EMPLOYEE_IP)):
        resp = await IocService(db, role).export(IocExportFormat.CSV, IocFilter())
        body = bytes(resp.body).decode()
        assert [r["value"] for r in csv.DictReader(io.StringIO(body))] == [expected]
